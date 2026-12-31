miaw_av_core.py#!/usr/bin/env python3
import argparse
import hashlib
import hmac
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ENGINE_BIN = os.path.join(BASE_DIR, "engine", "miaw_engine")
GATE_DIR = os.path.join(BASE_DIR, "gate")
GATE_CLASS = os.path.join(GATE_DIR, "MiawPolicyGate.class")
QUARANTINE_DIR = os.path.join(BASE_DIR, "quarantine")
DB_PATH = os.path.join(BASE_DIR, "miaw_state.db")

ADB_BIN = shutil.which("adb") or "/usr/bin/adb"
JAVA_BIN = shutil.which("java")

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
SAFE_PKG_PREFIXES = (
    "com.google.",
    "com.android.",
    "com.miui.",
    "com.xiaomi.",
    "com.mi.",
    "com.whatsapp",
    "org.malwarebytes.",
)


def init_db():
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE IF NOT EXISTS bad_hashes (sha256 TEXT PRIMARY KEY, label TEXT, added_at TEXT)"
    )
    cur.execute(
        "CREATE TABLE IF NOT EXISTS safe_hashes (sha256 TEXT PRIMARY KEY, label TEXT, added_at TEXT)"
    )
    cur.execute(
        """CREATE TABLE IF NOT EXISTS quarantine_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sha256 TEXT,
            original_path TEXT,
            quarantine_path TEXT,
            reason TEXT,
            score INTEGER,
            source TEXT,
            created_at TEXT,
            restored INTEGER DEFAULT 0
        )"""
    )
    cur.execute(
        """CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT,
            sha256 TEXT,
            action TEXT,
            score INTEGER,
            ai_verdict TEXT,
            reason TEXT,
            scanned_at TEXT
        )"""
    )
    cur.execute(
        "INSERT OR IGNORE INTO bad_hashes VALUES (?, ?, ?)",
        (EICAR_SHA256, "EICAR Standard Test File", now_iso()),
    )
    conn.commit()
    return conn


def now_iso():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def sha256_local(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(16384), b""):
            h.update(chunk)
    return h.hexdigest()


def run_adb(args, timeout=20):
    try:
        res = subprocess.run(
            [ADB_BIN] + args, capture_output=True, text=True, timeout=timeout
        )
        return res.returncode, res.stdout.strip(), res.stderr.strip()
    except FileNotFoundError:
        return 127, "", "adb tidak ditemukan"
    except subprocess.TimeoutExpired:
        return 124, "", "adb timeout"


def adb_shell(cmd, timeout=20):
    return run_adb(["shell", cmd], timeout=timeout)[1]


def check_device():
    rc, out, err = run_adb(["devices"])
    if rc != 0:
        print(f"[!] ADB error: {err}")
        return None
    for line in out.splitlines():
        if line.strip().endswith("\tdevice"):
            return line.split("\t")[0]
    return None


def run_cpp_engine(local_path):
    if not os.path.isfile(ENGINE_BIN):
        return {
            "error": "engine_missing",
            "path": local_path,
            "size": os.path.getsize(local_path),
            "sha256": sha256_local(local_path),
            "is_empty": os.path.getsize(local_path) == 0,
            "magic": "unknown",
            "entropy": 0.0,
            "eicar": False,
            "indicators": [],
        }
    res = subprocess.run(
        [ENGINE_BIN, local_path], capture_output=True, text=True, timeout=30
    )
    try:
        return json.loads(res.stdout.strip())
    except json.JSONDecodeError:
        return {"error": f"bad_engine_json: {res.stdout[:120]}"}


def parse_json_loose(text):
    cleaned = text.strip()
    cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    return json.loads(cleaned)


def ask_gemini(target_name, cpp_info, permissions="", extra_context=""):
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return {
            "verdict": "SKIPPED",
            "confidence": 0,
            "reason": "GEMINI_API_KEY belum di-export",
        }

    model = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash").strip()
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

    prompt = (
        "Kamu adalah analis malware Android yang ketat dan anti-false-positive. "
        "Jangan asal menuduh file normal atau file kosong sebagai malware. "
        "Kembalikan HANYA JSON valid dengan format persis: "
        '{"verdict":"AMAN|MENCURIGAKAN|BAHAYA","confidence":0-100,"reason":"1 kalimat singkat"}.\n\n'
        f"Target: {target_name}\n"
        f"Ukuran: {cpp_info.get('size', 0)} byte\n"
        f"Magic/Tipe: {cpp_info.get('magic', 'unknown')}\n"
        f"Entropy: {cpp_info.get('entropy', 0.0)}\n"
        f"Indikator C++: {cpp_info.get('indicators', [])}\n"
        f"Izin/AppOps: {permissions or 'tidak diketahui'}\n"
        f"Konteks tambahan: {extra_context or '-'}"
    )

    body = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
        },
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        text = payload["candidates"][0]["content"]["parts"][0]["text"]
        parsed = parse_json_loose(text)
        verdict = str(parsed.get("verdict", "UNAVAILABLE")).upper()
        if verdict not in ("AMAN", "MENCURIGAKAN", "BAHAYA"):
            verdict = "UNAVAILABLE"
        conf = int(max(0, min(100, float(parsed.get("confidence", 0)))))
        reason = str(parsed.get("reason", ""))[:200]
        return {"verdict": verdict, "confidence": conf, "reason": reason}
    except urllib.error.HTTPError as e:
        return {
            "verdict": "UNAVAILABLE",
            "confidence": 0,
            "reason": f"HTTP {e.code} dari Gemini API",
        }
    except Exception as e:
        return {
            "verdict": "UNAVAILABLE",
            "confidence": 0,
            "reason": f"API error ({type(e).__name__}), fail-open",
        }


def python_gate_fallback(
    is_empty,
    is_eicar,
    known_bad,
    known_safe,
    magic,
    entropy,
    ind_count,
    whitelisted_pkg,
    ai_verdict,
    ai_conf,
    has_sms_overlay,
    has_acc,
):
    if known_safe:
        return {"action": "ALLOW", "score": 0, "reason": "verified_safe_hash_whitelist"}
    if is_empty:
        return {"action": "CLEAN_JUNK", "score": 0, "reason": "empty_zero_byte_file"}
    if known_bad or is_eicar:
        return {"action": "QUARANTINE_AUTO", "score": 100, "reason": "confirmed_bad_signature"}
    if whitelisted_pkg and not has_acc and not has_sms_overlay:
        return {"action": "ALLOW", "score": 5, "reason": "whitelisted_system_package"}

    score = 0
    if has_acc:
        score += 35
    if has_sms_overlay:
        score += 35
    if magic in ("dex", "script", "elf"):
        score += 15
    if ind_count >= 3:
        score += 20
    elif ind_count >= 1:
        score += 10
    if entropy > 7.2 and magic != "zip_apk":
        score += 15

    v = ai_verdict.upper()
    if v == "BAHAYA":
        score += 35 if ai_conf >= 85 else 20
    elif v == "MENCURIGAKAN":
        score += 15
    elif v == "AMAN" and ai_conf >= 80:
        score -= 25

    score = max(0, min(100, score))
    multi = (ind_count >= 2) or has_acc or has_sms_overlay
    if score >= 75 and multi:
        return {"action": "QUARANTINE_AUTO", "score": score, "reason": "high_score_multiple_confirmed_signals"}
    if score >= 45:
        return {"action": "ASK_USER", "score": score, "reason": "moderate_risk_requires_confirmation"}
    if score >= 20:
        return {"action": "MONITOR", "score": score, "reason": "low_signal_logged_only"}
    return {"action": "ALLOW", "score": score, "reason": "clean_or_suppressed_false_positive"}


def run_policy_gate(
    sha256,
    is_empty,
    is_eicar,
    known_bad,
    known_safe,
    magic,
    entropy,
    ind_count,
    whitelisted_pkg,
    ai_verdict,
    ai_conf,
    has_sms_overlay,
    has_acc,
):
    if JAVA_BIN and os.path.isfile(GATE_CLASS):
        args = [
            JAVA_BIN,
            "-cp",
            GATE_DIR,
            "MiawPolicyGate",
            sha256 or "none",
            str(is_empty).lower(),
            str(is_eicar).lower(),
            str(known_bad).lower(),
            str(known_safe).lower(),
            magic or "other",
            f"{float(entropy):.2f}",
            str(int(ind_count)),
            str(whitelisted_pkg).lower(),
            ai_verdict or "SKIPPED",
            str(int(ai_conf)),
            str(has_sms_overlay).lower(),
            str(has_acc).lower(),
        ]
        try:
            res = subprocess.run(args, capture_output=True, text=True, timeout=10)
            return json.loads(res.stdout.strip())
        except Exception:
            pass
    return python_gate_fallback(
        is_empty,
        is_eicar,
        known_bad,
        known_safe,
        magic,
        entropy,
        ind_count,
        whitelisted_pkg,
        ai_verdict,
        ai_conf,
        has_sms_overlay,
        has_acc,
    )


def evaluate_file(conn, local_path, display_name, permissions="", extra_ctx="", use_ai=True):
    cpp = run_cpp_engine(local_path)
    if "error" in cpp and "sha256" not in cpp:
        return {"error": cpp["error"], "action": "MONITOR", "score": 0}

    sha = cpp.get("sha256", "")
    is_empty = bool(cpp.get("is_empty", False))
    is_eicar = bool(cpp.get("eicar", False))
    magic = cpp.get("magic", "other")
    entropy = float(cpp.get("entropy", 0.0))
    indicators = cpp.get("indicators", [])

    cur = conn.cursor()
    known_bad = cur.execute("SELECT 1 FROM bad_hashes WHERE sha256=?", (sha,)).fetchone() is not None
    known_safe = cur.execute("SELECT 1 FROM safe_hashes WHERE sha256=?", (sha,)).fetchone() is not None

    if known_safe or known_bad or is_empty or is_eicar or not use_ai:
        ai = {"verdict": "SKIPPED", "confidence": 0, "reason": "resolved_locally"}
    else:
        ai = ask_gemini(display_name, cpp, permissions=permissions, extra_context=extra_ctx)

    gate = run_policy_gate(
        sha,
        is_empty,
        is_eicar,
        known_bad,
        known_safe,
        magic,
        entropy,
        len(indicators),
        False,
        ai["verdict"],
        ai["confidence"],
        False,
        False,
    )

    cur.execute(
        "INSERT INTO scan_history (target, sha256, action, score, ai_verdict, reason, scanned_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            display_name,
            sha,
            gate["action"],
            gate["score"],
            ai["verdict"],
            ai["reason"] if ai["verdict"] != "SKIPPED" else gate["reason"],
            now_iso(),
        ),
    )
    conn.commit()
    return {"cpp": cpp, "ai": ai, "gate": gate}


def quarantine_from_device(conn, remote_path, local_tmp, sha, reason, score):
    safe_base = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(remote_path))
    q_name = f"{datetime.now().strftime('%Y%m%d_%H%M%S')}_{sha[:8]}_{safe_base}"
    q_path = os.path.join(QUARANTINE_DIR, q_name)
    shutil.copy2(local_tmp, q_path)

    # Verifikasi SHA-256 file karantina cocok sebelum hapus di HP
    if sha256_local(q_path) != sha:
        os.remove(q_path)
        print("      [!] Batal hapus: SHA-256 salinan karantina tidak cocok.")
        return False

    adb_shell(f"rm -f {shlex.quote(remote_path)}")
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO quarantine_log (sha256, original_path, quarantine_path, reason, score, source, created_at) VALUES (?, ?, ?, ?, ?, 'adb', ?)",
        (sha, remote_path, q_path, reason, score, now_iso()),
    )
    conn.commit()
    print(f"      -> [QUARANTINED] {q_path}")
    print(f"      -> [DELETED] Dihapus aman dari HP (bisa di-restore pakai --restore)")
    return True


def print_verdict(name, res):
    if "cpp" not in res:
        print(f"\n  [!] Gagal scan {name}: {res.get('error', 'unknown_error')}")
        return
    cpp = res["cpp"]
    ai = res["ai"]
    gate = res["gate"]
    print(f"\n  [*] Target : {name}")
    print(f"      Size   : {cpp.get('size')} B | Magic: {cpp.get('magic')} | Entropy: {cpp.get('entropy')}")
    print(f"      SHA256 : {cpp.get('sha256')}")
    if cpp.get("indicators"):
        print(f"      C++    : {', '.join(cpp['indicators'])}")
    print(f"      Gemini : {ai['verdict']} ({ai['confidence']}%) - {ai['reason']}")
    print(f"      GATE   : {gate['action']} (score={gate['score']}/100, {gate['reason']})")


def audit_device_system(conn):
    print("\n=== [1] INTEGRITAS SISTEM (NON-ROOT) ===")
    checks = {
        "Device": ("getprop ro.product.device", "moon"),
        "Bootloader Locked": ("getprop ro.boot.flash.locked", "1"),
        "VBMeta State": ("getprop ro.boot.vbmeta.device_state", "locked"),
        "Build Tags": ("getprop ro.build.tags", "release-keys"),
        "SELinux": ("getenforce", "Enforcing"),
    }
    for label, (cmd, expected) in checks.items():
        val = adb_shell(cmd)
        status = "OK" if val == expected else "WARN"
        print(f"  [{status}] {label:<18}: {val}")

    print("\n=== [2] HEURISTIC RAT & SMS STEALER ===")
    acc = adb_shell("settings get secure enabled_accessibility_services")
    has_acc = bool(acc and acc != "null")
    print(f"  [{'WARN' if has_acc else 'OK'}] Accessibility     : {acc if has_acc else 'Bersih'}")

    sms_read = set(adb_shell("cmd appops query-op --user 0 READ_SMS allow").splitlines())
    sms_recv = set(adb_shell("cmd appops query-op --user 0 RECEIVE_SMS allow").splitlines())
    overlay = set(adb_shell("cmd appops query-op --user 0 SYSTEM_ALERT_WINDOW allow").splitlines())
    suspects = sorted(
        p.strip()
        for p in ((sms_read | sms_recv) & overlay)
        if p.strip() and not p.strip().startswith(SAFE_PKG_PREFIXES)
    )
    if suspects:
        for pkg in suspects:
            ai = ask_gemini(
                pkg,
                {"size": 0, "magic": "installed_pkg", "entropy": 0, "indicators": []},
                permissions="READ_SMS/RECEIVE_SMS + SYSTEM_ALERT_WINDOW",
                extra_context=f"accessibility={acc}",
            )
            gate = run_policy_gate(
                pkg, False, False, False, False, "installed_pkg", 0.0, 2, False,
                ai["verdict"], ai["confidence"], True, has_acc
            )
            print(f"  [CEK] {pkg} -> {gate['action']} (score={gate['score']}, AI={ai['verdict']}: {ai['reason']})")
    else:
        print("  [OK] Tidak ada app asing dengan kombinasi SMS + Overlay.")


def list_device_candidates():
    raw = adb_shell(
        "find /sdcard/ -type f \\( -iname '*.apk' -o -iname '*.dex' -o -iname '*.sh' \\) 2>/dev/null"
    )
    return [line.strip() for line in raw.splitlines() if line.strip()]


def get_remote_stat(remote_path):
    out = adb_shell(f"stat -c '%s:%Y' {shlex.quote(remote_path)} 2>/dev/null")
    return out.strip() if ":" in out else ""


def scan_device_files(conn, interactive=True, clean_junk=False, seen_cache=None):
    print("\n=== [3] SCAN FILE BERPOTENSI (.apk / .dex / .sh) ===")
    files = list_device_candidates()
    if not files:
        print("  [OK] /sdcard/ bersih dari file .apk/.dex/.sh.")
        return

    tmp_dir = tempfile.mkdtemp(prefix="miaw_scan_")
    try:
        for remote_path in files:
            sig = get_remote_stat(remote_path)
            if seen_cache is not None and sig and seen_cache.get(remote_path) == sig:
                continue

            local_tmp = os.path.join(tmp_dir, os.path.basename(remote_path))
            rc, _, err = run_adb(["pull", remote_path, local_tmp], timeout=60)
            if rc != 0 or not os.path.exists(local_tmp):
                print(f"  [!] Gagal pull {remote_path}: {err}")
                continue

            res = evaluate_file(conn, local_tmp, remote_path, use_ai=True)
            print_verdict(remote_path, res)
            action = res["gate"]["action"]
            sha = res["cpp"]["sha256"]
            score = res["gate"]["score"]

            if action == "QUARANTINE_AUTO":
                quarantine_from_device(conn, remote_path, local_tmp, sha, res["gate"]["reason"], score)
            elif action == "CLEAN_JUNK":
                if clean_junk:
                    adb_shell(f"rm -f {shlex.quote(remote_path)}")
                    print("      -> [CLEANED] File 0-byte kosong dihapus (--clean-junk).")
                else:
                    print("      -> [INFO] File 0-byte kosong/corrupt (bukan malware). Pakai --clean-junk buat hapus.")
            elif action == "ASK_USER" and interactive:
                choice = input("      [?] Pilih aksi: [k]arantina / [w]hitelist SHA256 / [s]kip > ").strip().lower()
                if choice == "k":
                    quarantine_from_device(conn, remote_path, local_tmp, sha, "user_confirmed", score)
                elif choice == "w":
                    conn.execute("INSERT OR REPLACE INTO safe_hashes VALUES (?, ?, ?)", (sha, remote_path, now_iso()))
                    conn.commit()
                    print("      -> [WHITELISTED] Hash ditandai aman selamanya.")

            if seen_cache is not None and sig:
                seen_cache[remote_path] = sig
            try:
                os.remove(local_tmp)
            except OSError:
                pass
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def watch_loop(conn, interval=10, clean_junk=False):
    print(f"[+] Real-time ADB Watch aktif (interval {interval}s). Ctrl+C buat berhenti.")
    seen_files = {}
    seen_pkgs = set(
        p.strip() for p in adb_shell("pm list packages -3 | cut -f2 -d:").splitlines() if p.strip()
    )
    print(f"[+] Baseline {len(seen_pkgs)} app pihak ketiga dicatat.")
    try:
        while True:
            if not check_device():
                print(f"[{now_iso()}] Menunggu koneksi ADB...")
                time.sleep(interval)
                continue

            cur_pkgs = set(
                p.strip() for p in adb_shell("pm list packages -3 | cut -f2 -d:").splitlines() if p.strip()
            )
            new_pkgs = cur_pkgs - seen_pkgs
            for pkg in sorted(new_pkgs):
                if pkg.startswith(SAFE_PKG_PREFIXES):
                    seen_pkgs.add(pkg)
                    continue
                perms = adb_shell(f"dumpsys package {shlex.quote(pkg)} | grep 'granted=true' | head -n 30")
                ai = ask_gemini(pkg, {"size": 0, "magic": "installed_pkg", "entropy": 0, "indicators": []}, permissions=perms)
                print(f"\n[{now_iso()}] [APP BARU] {pkg} -> Gemini: {ai['verdict']} ({ai['confidence']}%) - {ai['reason']}")
                seen_pkgs.add(pkg)

            scan_device_files(conn, interactive=False, clean_junk=clean_junk, seen_cache=seen_files)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[+] Watch dihentikan.")


def harden_device():
    print("\n=== [4] HARDENING REQUEST_INSTALL_PACKAGES ===")
    for pkg in ("com.whatsapp", "com.android.chrome", "com.mi.globalbrowser"):
        adb_shell(f"cmd appops set --user 0 {pkg} REQUEST_INSTALL_PACKAGES ignore")
        print(f"  [LOCKED] {pkg} -> ignore")


def start_server(conn, host, port):
    token = os.environ.get("MIAW_TOKEN", "").strip()
    if not token:
        print("[!] Peringatan: MIAW_TOKEN belum di-set. Disarankan export MIAW_TOKEN='rahasia' biar aman di Wi-Fi.")

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, obj):
            data = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            if self.path != "/analyze":
                self._send(404, {"error": "not_found"})
                return
            if token:
                sent = self.headers.get("X-Miaw-Token", "")
                if not hmac.compare_digest(sent, token):
                    self._send(401, {"error": "unauthorized"})
                    return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 65536:
                    self._send(400, {"error": "invalid_content_length"})
                    return
                body = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                self._send(400, {"error": "invalid_json"})
                return

            sha = str(body.get("sha256", ""))
            fname = str(body.get("file", "unknown"))
            perms = str(body.get("permissions", ""))
            indicators = body.get("indicators", [])
            if not isinstance(indicators, list):
                indicators = []
            magic = str(body.get("magic", "other"))
            entropy = float(body.get("entropy", 0.0))
            is_empty = bool(body.get("is_empty", False))
            is_eicar = bool(body.get("is_eicar", False))
            has_acc = bool(body.get("has_accessibility", False))
            has_sms_ov = bool(body.get("has_sms_and_overlay", False))

            req_conn = sqlite3.connect(DB_PATH)
            try:
                cur = req_conn.cursor()
                known_bad = bool(sha) and cur.execute("SELECT 1 FROM bad_hashes WHERE sha256=?", (sha,)).fetchone() is not None
                known_safe = bool(sha) and cur.execute("SELECT 1 FROM safe_hashes WHERE sha256=?", (sha,)).fetchone() is not None
            finally:
                req_conn.close()

            if known_safe or known_bad or is_empty or is_eicar:
                ai = {"verdict": "SKIPPED", "confidence": 0, "reason": "resolved_locally"}
            else:
                cpp_stub = {"size": body.get("size", 0), "magic": magic, "entropy": entropy, "indicators": indicators}
                ai = ask_gemini(fname, cpp_stub, permissions=perms)

            gate = run_policy_gate(
                sha, is_empty, is_eicar, known_bad, known_safe, magic, entropy,
                len(indicators), False, ai["verdict"], ai["confidence"], has_sms_ov, has_acc
            )
            self._send(200, {"ai": ai, "gate": gate})

        def log_message(self, fmt, *args):
            print(f"[{now_iso()}] HTTP {self.address_string()} - {fmt % args}")

    print(f"[+] Miaw AV Server aktif di http://{host}:{port}/analyze (Ctrl+C buat stop)")
    server = ThreadingHTTPServer((host, port), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] Server berhenti.")


def main():
    parser = argparse.ArgumentParser(description="Miaw AV v2.0 (C++ + Java + Python + Gemini API)")
    parser.add_argument("--scan", action="store_true", help="Full scan POCO M6 via ADB")
    parser.add_argument("--clean-junk", action="store_true", help="Hapus file 0-byte kosong")
    parser.add_argument("--harden", action="store_true", help="Kunci REQUEST_INSTALL_PACKAGES WA/Chrome/MiBrowser")
    parser.add_argument("--watch", action="store_true", help="Mode pantau real-time via ADB")
    parser.add_argument("--interval", type=int, default=10, help="Interval watch (detik)")
    parser.add_argument("--scan-file", type=str, help="Scan 1 file lokal di Kali Linux")
    parser.add_argument("--server", action="store_true", help="Jalankan HTTP server buat Kotlin Agent")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--list-quarantine", action="store_true")
    parser.add_argument("--restore", type=int, help="Restore file karantina ke HP berdasarkan ID")
    parser.add_argument("--whitelist", type=str, help="Tambahkan SHA-256 ke whitelist aman")
    args = parser.parse_args()

    conn = init_db()
    print(f"=== MIAW AV v2.0 | Engine: {'OK' if os.path.isfile(ENGINE_BIN) else 'MISSING'} | Java Gate: {'OK' if (JAVA_BIN and os.path.isfile(GATE_CLASS)) else 'PY-FALLBACK'} | Gemini Key: {'OK' if os.environ.get('GEMINI_API_KEY') else 'NONE'} ===")

    if args.whitelist:
        conn.execute("INSERT OR REPLACE INTO safe_hashes VALUES (?, ?, ?)", (args.whitelist.strip().lower(), "manual_whitelist", now_iso()))
        conn.commit()
        print(f"[+] Whitelisted: {args.whitelist}")
        return

    if args.list_quarantine:
        rows = conn.execute("SELECT id, sha256, original_path, reason, restored, created_at FROM quarantine_log ORDER BY id DESC").fetchall()
        if not rows:
            print("Karantina kosong.")
        for r in rows:
            status = "RESTORED" if r[4] else "QUARANTINED"
            print(f"[{r[0]}] {status} | {r[5]} | {r[2]} | sha256={r[1][:12]}... ({r[3]})")
        return

    if args.restore is not None:
        row = conn.execute("SELECT original_path, quarantine_path FROM quarantine_log WHERE id=?", (args.restore,)).fetchone()
        if not row:
            print("[!] ID karantina tidak ditemukan.")
            return
        if not check_device():
            print("[!] Hubungkan HP via ADB dulu.")
            return
        rc, _, err = run_adb(["push", row[1], row[0]])
        if rc == 0:
            conn.execute("UPDATE quarantine_log SET restored=1 WHERE id=?", (args.restore,))
            conn.commit()
            print(f"[+] Restored ke {row[0]}")
        else:
            print(f"[!] Gagal restore: {err}")
        return

    if args.scan_file:
        if not os.path.isfile(args.scan_file):
            print("[!] File tidak ditemukan.")
            sys.exit(1)
        res = evaluate_file(conn, args.scan_file, args.scan_file, use_ai=True)
        print_verdict(args.scan_file, res)
        return

    if args.server:
        start_server(conn, args.host, args.port)
        return

    if args.watch:
        watch_loop(conn, interval=args.interval, clean_junk=args.clean_junk)
        return

    if args.scan or args.harden:
        serial = check_device()
        if not serial:
            print("[!] Tidak ada HP terdeteksi. Pastikan USB Debugging aktif.")
            sys.exit(1)
        print(f"[+] Connected: {serial}")
        if args.scan:
            audit_device_system(conn)
            scan_device_files(conn, interactive=True, clean_junk=args.clean_junk)
        if args.harden:
            harden_device()
        print("\n[✓] Selesai!")
        return

    parser.print_help()


if __name__ == "__main__":
    main()
