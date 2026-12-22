"""
Tệp: server.py
Tác giả: Lê Hữu Tài Chinh - 3120224019 (@derustdev) - TV1 & Lê Dương Hoàng Hải - 3120224042 (@hai2k6it) - TV6, Nhóm 06 (ĐT08)
Mô tả:
    Máy chủ Web cục bộ (0 thư viện ngoài, dùng `http.server` chuẩn Python)
    phục vụ giao diện Web Demo trong thư mục `web/` và cung cấp REST API JSON
    kết nối trực tiếp tới toàn bộ mã nguồn trong `src/` và `tests/`.

Chạy bằng lệnh:
    python server.py
    (Sau đó mở trình duyệt tại: http://127.0.0.1:8000)
"""

from __future__ import annotations

import argparse
import csv
import json
import mimetypes
import sys
import time
import unittest
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Tuple
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.attacks.common_modulus import attack_common_modulus
from src.attacks.factoring import factor_modulus, recover_private_key_from_factors
from src.attacks.small_e import attack_hastad_broadcast, attack_small_e_direct
from src.math_utils import (
    extended_gcd,
    extended_gcd_trace,
    generate_prime,
    is_probable_prime,
    miller_rabin_trace,
    mod_exp,
    mod_exp_trace,
    mod_inverse,
)
from src.rsa_core import (
    RSAPublicKey,
    bytes_to_int,
    decrypt_int,
    decrypt_text,
    encrypt_int,
    encrypt_text,
    generate_keypair,
    validate_rsa_params,
)
from src.rsa_defense import HAS_CRYPTOGRAPHY, oaep_decrypt, oaep_encrypt, verify_with_cryptography_library

WEB_DIR = PROJECT_ROOT / "web"
EVIDENCE_DIR = PROJECT_ROOT / "evidence"
MAX_BODY_BYTES = 64 * 1024  # Giới hạn kích thước JSON gửi lên (64 KB)


def _truncate_hex(value: int, max_chars: int = 72) -> str:
    h = hex(value)
    if len(h) <= max_chars:
        return h
    return f"{h[:max_chars]}... ({value.bit_length()} bit)"


def _handle_rsa_demo(payload: Dict[str, Any]) -> Dict[str, Any]:
    bits = int(payload.get("bits", 512))
    e = int(payload.get("e", 65537))
    plaintext = str(payload.get("plaintext", "Xin chao ATTT - Nhom 06 - DT08!"))

    if bits < 128 or bits > 2048:
        raise ValueError("Độ dài khóa trên giao diện Web hỗ trợ từ 128 đến 2048 bit.")

    warnings = validate_rsa_params(bits, e)
    t0 = time.perf_counter()
    kp = generate_keypair(bits=bits, e=e)
    ct = encrypt_text(plaintext, kp.public_key)
    decrypted = decrypt_text(ct, kp.private_key)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    return {
        "bits": kp.public_key.bit_length,
        "e": kp.public_key.e,
        "n_preview": _truncate_hex(kp.public_key.n, 64),
        "n_full": hex(kp.public_key.n),
        "plaintext": plaintext,
        "ciphertext_hex": _truncate_hex(ct, 80),
        "ciphertext_full_hex": hex(ct),
        "decrypted": decrypted,
        "verified": decrypted == plaintext,
        "elapsed_ms": round(elapsed_ms, 2),
        "warning": " ".join(warnings),
    }


def _handle_hand_example(payload: Dict[str, Any]) -> Dict[str, Any]:
    p = int(payload.get("p", 61))
    q = int(payload.get("q", 53))
    e = int(payload.get("e", 17))
    m = int(payload.get("m", 65))

    if p == q or p < 3 or q < 3 or p > 10**6 or q > 10**6:
        raise ValueError("Chọn hai số nguyên tố nhỏ khác nhau p, q trong đoạn [3, 1.000.000].")
    if not is_probable_prime(p):
        raise ValueError(f"p = {p} không phải là số nguyên tố (kiểm tra bởi Miller-Rabin).")
    if not is_probable_prime(q):
        raise ValueError(f"q = {q} không phải là số nguyên tố (kiểm tra bởi Miller-Rabin).")

    n = p * q
    phi = (p - 1) * (q - 1)
    g, _, _ = extended_gcd(e, phi)
    if g != 1:
        raise ValueError(f"gcd(e={e}, phi(n)={phi}) = {g} != 1. Hãy chọn số e khác.")
    if m < 0 or m >= n:
        raise ValueError(f"Thông điệp số m phải nằm trong đoạn [0, {n - 1}].")

    d = mod_inverse(e, phi)
    c, enc_steps = mod_exp_trace(m, e, n)
    m_dec = mod_exp(c, d, n)
    _, _, _, gcd_steps = extended_gcd_trace(e, phi)

    return {
        "p": p,
        "q": q,
        "n": n,
        "phi": phi,
        "e": e,
        "d": d,
        "m": m,
        "c": c,
        "m_decrypted": m_dec,
        "verified": m_dec == m,
        "enc_steps_count": len(enc_steps),
        "gcd_steps_count": len(gcd_steps),
        "enc_steps": enc_steps,
    }


def _handle_rsa_trace(payload: Dict[str, Any]) -> Dict[str, Any]:
    """API hiển thị từng bước thuật toán (Bình phương & Nhân, Euclid mở rộng, Miller-Rabin)."""
    algo = str(payload.get("algo", "mod_exp"))

    if algo == "mod_exp":
        base = int(payload.get("a", 3))
        exponent = int(payload.get("b", 13))
        modulus = int(payload.get("n", 17))
        if exponent < 0 or exponent > 10**18 or modulus <= 0:
            raise ValueError("Tham số không hợp lệ (cần 0 <= b <= 10^18 và n > 0).")
        res, steps = mod_exp_trace(base, exponent, modulus)
        return {
            "algo": "mod_exp",
            "summary": f"{base}^{exponent} mod {modulus} = {res}",
            "result": res,
            "steps": steps,
        }

    if algo == "extended_gcd":
        a = int(payload.get("a", 17))
        b = int(payload.get("b", 3120))
        if abs(a) > 10**18 or abs(b) > 10**18:
            raise ValueError("Tham số vượt quá giới hạn hiển thị bảng bước.")
        g, x, y, steps = extended_gcd_trace(a, b)
        return {
            "algo": "extended_gcd",
            "summary": f"gcd({a}, {b}) = {g}; ({x})*{a} + ({y})*{b} = {g}",
            "gcd": g,
            "x": x,
            "y": y,
            "steps": steps,
        }

    if algo == "miller_rabin":
        n = int(payload.get("n", 561))
        if n < 2 or n > 10**18:
            raise ValueError("Cần chọn số nguyên n trong đoạn [2, 10^18].")
        probable, steps = miller_rabin_trace(n, bases=(2, 3, 5))
        return {
            "algo": "miller_rabin",
            "summary": f"n = {n} -> {'Có khả năng nguyên tố' if probable else 'Hợp số chắc chắn'}",
            "is_probable_prime": probable,
            "steps": steps,
        }

    raise ValueError("Thuật toán trace phải là mod_exp, extended_gcd hoặc miller_rabin.")


def _handle_attack_small_e(payload: Dict[str, Any]) -> Dict[str, Any]:
    mode = str(payload.get("mode", "direct"))
    plaintext = str(payload.get("plaintext", "SECRET_E3"))
    bits = int(payload.get("bits", 512))

    if bits < 256 or bits > 1024:
        raise ValueError("Độ dài khóa minh họa nên nằm trong đoạn 256–1024 bit.")

    if mode == "broadcast":
        receivers = [generate_keypair(bits=bits, e=3) for _ in range(3)]
        cts = [encrypt_text(plaintext, r.public_key) for r in receivers]
        res = attack_hastad_broadcast(cts, [r.public_key for r in receivers], e=3)
        return {
            "mode": "Håstad's Broadcast Attack (CRT, 3 người nhận, e = 3)",
            "bits": bits,
            "plaintext": plaintext,
            "success": res.success,
            "recovered_text": res.recovered_text,
            "detail": res.detail,
            "ciphertexts_preview": [_truncate_hex(c, 42) for c in cts],
        }

    kp = generate_keypair(bits=bits, e=3)
    ct = encrypt_text(plaintext, kp.public_key)
    m_int = bytes_to_int(plaintext.encode("utf-8"))
    res = attack_small_e_direct(ct, e=3)
    return {
        "mode": "Tấn công trực tiếp e = 3 (lấy căn bậc 3 nguyên)",
        "bits": bits,
        "plaintext": plaintext,
        "m3_bit_length": (m_int ** 3).bit_length(),
        "n_bit_length": kp.public_key.bit_length,
        "m3_less_than_n": (m_int ** 3) < kp.public_key.n,
        "ciphertext_preview": _truncate_hex(ct, 56),
        "success": res.success,
        "recovered_text": res.recovered_text,
        "detail": res.detail,
    }


def _handle_attack_common_mod(payload: Dict[str, Any]) -> Dict[str, Any]:
    plaintext = str(payload.get("plaintext", "COMMON_MODULUS_LEAKED!"))
    e1 = int(payload.get("e1", 17))
    e2 = int(payload.get("e2", 65537))
    bits = int(payload.get("bits", 512))

    if bits < 256 or bits > 1024:
        raise ValueError("Độ dài khóa minh họa nên nằm trong đoạn 256–1024 bit.")
    if e1 < 3 or e2 < 3 or e1 == e2:
        raise ValueError("e1 và e2 phải là hai số nguyên lẻ >= 3 và khác nhau.")

    kp = generate_keypair(bits=bits, e=e1)
    n = kp.public_key.n
    phi = (kp.private_key.p - 1) * (kp.private_key.q - 1)

    if extended_gcd(e2, phi)[0] != 1:
        raise ValueError(f"e2 = {e2} không nguyên tố cùng nhau với phi(n) ngẫu nhiên, hãy bấm chạy lại hoặc đổi e2.")

    c1 = encrypt_text(plaintext, RSAPublicKey(n=n, e=e1))
    c2 = encrypt_text(plaintext, RSAPublicKey(n=n, e=e2))
    res = attack_common_modulus(n, e1, e2, c1, c2)

    return {
        "bits": bits,
        "n_preview": _truncate_hex(n, 52),
        "e1": e1,
        "e2": e2,
        "s1": res.s1,
        "s2": res.s2,
        "plaintext": plaintext,
        "success": res.success,
        "recovered_text": res.recovered_text,
        "detail": res.detail,
    }


def _handle_attack_factoring(payload: Dict[str, Any]) -> Dict[str, Any]:
    bits = int(payload.get("bits", 48))
    method = str(payload.get("method", "pollard_rho"))
    secret_num = int(payload.get("secret_num", 123456789))

    if bits < 24 or bits > 68:
        raise ValueError("Trên giao diện Web giới hạn 24–68 bit để phản hồi nhanh (< 5 giây).")
    if method not in ("pollard_rho", "fermat", "trial_division"):
        raise ValueError("Thuật toán phải là pollard_rho, fermat hoặc trial_division.")

    if method == "fermat":
        # Sinh hai số nguyên tố gần nhau để minh họa điểm yếu Fermat
        half = bits // 2
        p = generate_prime(half)
        q = p + 2
        while not is_probable_prime(q):
            q += 2
        n = p * q
        phi = (p - 1) * (q - 1)
        e = 65537 if extended_gcd(65537, phi)[0] == 1 else 17
        pub = RSAPublicKey(n=n, e=e)
    else:
        kp = generate_keypair(bits=bits, e=65537)
        pub = kp.public_key

    if secret_num < 0 or secret_num >= pub.n:
        secret_num = secret_num % (pub.n - 2) + 1

    ct = encrypt_int(secret_num, pub)
    fac = factor_modulus(pub.n, method=method, timeout_seconds=5.0)

    recovered_secret = None
    if fac.success and fac.p and fac.q:
        priv = recover_private_key_from_factors(pub, fac.p, fac.q)
        recovered_secret = decrypt_int(ct, priv)

    return {
        "bits": pub.bit_length,
        "method": method,
        "n": str(pub.n),
        "secret_num": secret_num,
        "success": fac.success,
        "elapsed_ms": round(fac.elapsed_seconds * 1000.0, 3),
        "p": str(fac.p) if fac.p else None,
        "q": str(fac.q) if fac.q else None,
        "recovered_secret": recovered_secret,
        "matched": recovered_secret == secret_num,
        "detail": fac.detail,
    }


def _handle_defense_oaep(payload: Dict[str, Any]) -> Dict[str, Any]:
    plaintext = str(payload.get("plaintext", "SECRET_E3"))
    bits = int(payload.get("bits", 1024))
    tamper = bool(payload.get("tamper", True))

    if bits < 1024 or bits > 2048:
        raise ValueError("RSA-OAEP (SHA-256) cần khóa từ 1024 đến 2048 bit.")

    raw = plaintext.encode("utf-8")
    kp = generate_keypair(bits=bits, e=65537)
    ct1 = oaep_encrypt(raw, kp.public_key)
    ct2 = oaep_encrypt(raw, kp.public_key)
    dec1 = oaep_decrypt(ct1, kp.private_key).decode("utf-8")

    # Thử tấn công e = 3 ngay cả khi e nhỏ nhưng có OAEP
    kp_e3 = generate_keypair(bits=1024, e=3)
    ct_e3 = oaep_encrypt(raw, kp_e3.public_key)
    small_e_res = attack_small_e_direct(bytes_to_int(ct_e3), e=3)

    tamper_rejected = False
    tamper_message = "Chưa bật thử nghiệm sửa 1 byte."
    if tamper:
        modified = bytearray(ct1)
        modified[-1] ^= 0x01
        try:
            oaep_decrypt(bytes(modified), kp.private_key)
            tamper_rejected = False
            tamper_message = "Không phát hiện sửa đổi."
        except ValueError as exc:
            tamper_rejected = True
            tamper_message = str(exc)

    lib_verified = verify_with_cryptography_library(raw, kp) if HAS_CRYPTOGRAPHY else None

    return {
        "bits": bits,
        "plaintext": plaintext,
        "ct1_preview": f"0x{ct1.hex()[:56]}...",
        "ct2_preview": f"0x{ct2.hex()[:56]}...",
        "ct1_full_hex": f"0x{ct1.hex()}",
        "ct2_full_hex": f"0x{ct2.hex()}",
        "ciphertexts_different": ct1 != ct2,
        "decrypted": dec1,
        "decrypted_ok": dec1 == plaintext,
        "small_e_blocked": not small_e_res.success,
        "tamper_rejected": tamper_rejected,
        "tamper_message": tamper_message,
        "cryptography_installed": HAS_CRYPTOGRAPHY,
        "cryptography_verified": lib_verified,
    }


def _handle_benchmark_data() -> Dict[str, Any]:
    csv_path = EVIDENCE_DIR / "benchmark_results.csv"
    chart_path = EVIDENCE_DIR / "factoring_time_chart.png"
    rows = []
    if csv_path.exists():
        with csv_path.open("r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            rows = list(reader)

    return {
        "rows": rows,
        "has_chart": chart_path.exists(),
        "chart_url": "/evidence/factoring_time_chart.png",
    }


def _handle_run_tests() -> Dict[str, Any]:
    loader = unittest.TestLoader()
    suite = loader.discover(str(PROJECT_ROOT / "tests"), pattern="test_*.py")
    t0 = time.perf_counter()

    cases = []
    passed = 0
    failed = 0
    skipped = 0

    class _CollectingResult(unittest.TestResult):
        def addSuccess(self, test: unittest.TestCase) -> None:
            super().addSuccess(test)
            nonlocal passed
            passed += 1
            cases.append({
                "name": test._testMethodName,
                "doc": (test.shortDescription() or "").strip(),
                "status": "PASS",
            })

        def addSkip(self, test: unittest.TestCase, reason: str) -> None:
            super().addSkip(test, reason)
            nonlocal skipped
            skipped += 1
            cases.append({
                "name": test._testMethodName,
                "doc": f"{(test.shortDescription() or '').strip()} [Skip: {reason}]".strip(),
                "status": "SKIP",
            })

        def addFailure(self, test: unittest.TestCase, err: Any) -> None:
            super().addFailure(test, err)
            nonlocal failed
            failed += 1
            cases.append({
                "name": test._testMethodName,
                "doc": (test.shortDescription() or "").strip(),
                "status": "FAIL",
            })

        def addError(self, test: unittest.TestCase, err: Any) -> None:
            super().addError(test, err)
            nonlocal failed
            failed += 1
            cases.append({
                "name": test._testMethodName,
                "doc": (test.shortDescription() or "").strip(),
                "status": "ERROR",
            })

    result = _CollectingResult()
    suite.run(result)
    elapsed_s = round(time.perf_counter() - t0, 3)

    return {
        "total": passed + failed + skipped,
        "passed": passed,
        "skipped": skipped,
        "failed": failed,
        "elapsed_seconds": elapsed_s,
        "cases": cases,
    }


class DT08RequestHandler(BaseHTTPRequestHandler):
    """HTTP Handler phục vụ giao diện tĩnh `web/` và REST API JSON."""

    def log_message(self, format: str, *args: Any) -> None:
        print(f"[WebServer] {self.address_string()} - {format % args}")

    def _send_json(self, status: int, data: Dict[str, Any]) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_file(self, file_path: Path) -> None:
        if not file_path.exists() or not file_path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "Không tìm thấy tệp yêu cầu.")
            return
        mime, _ = mimetypes.guess_type(str(file_path))
        content_type = mime or "application/octet-stream"
        if content_type.startswith("text/") or content_type == "application/javascript":
            content_type += "; charset=utf-8"
        data = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length > MAX_BODY_BYTES:
            raise ValueError("Dữ liệu gửi lên vượt quá giới hạn cho phép.")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/benchmark/data":
            self._send_json(HTTPStatus.OK, _handle_benchmark_data())
            return

        if path == "/evidence/factoring_time_chart.png":
            self._send_file(EVIDENCE_DIR / "factoring_time_chart.png")
            return

        # Phục vụ tệp tĩnh trong `web/` (chặn path traversal)
        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        candidate = (WEB_DIR / rel).resolve()
        if WEB_DIR.resolve() not in candidate.parents and candidate != WEB_DIR.resolve():
            self.send_error(HTTPStatus.FORBIDDEN, "Truy cập không hợp lệ.")
            return
        self._send_file(candidate)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        routes: Dict[str, Any] = {
            "/api/rsa/demo": _handle_rsa_demo,
            "/api/rsa/hand-example": _handle_hand_example,
            "/api/rsa/trace": _handle_rsa_trace,
            "/api/attack/small-e": _handle_attack_small_e,
            "/api/attack/common-mod": _handle_attack_common_mod,
            "/api/attack/factoring": _handle_attack_factoring,
            "/api/defense/oaep": _handle_defense_oaep,
        }

        try:
            if path == "/api/tests/run":
                self._send_json(HTTPStatus.OK, _handle_run_tests())
                return

            handler_fn = routes.get(path)
            if handler_fn is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint không tồn tại."})
                return

            payload = self._read_json_body()
            result = handler_fn(payload)
            self._send_json(HTTPStatus.OK, result)
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "Đã xảy ra lỗi nội bộ khi xử lý yêu cầu."},
            )


def run_server(host: str = "127.0.0.1", port: int = 8000) -> None:
    server = ThreadingHTTPServer((host, port), DT08RequestHandler)
    print("=" * 68)
    print(f"  Web Demo ĐT08 - Nhóm 06 đang chạy tại: http://{host}:{port}")
    print("  Nhấn Ctrl + C để dừng máy chủ.")
    print("=" * 68)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nĐã dừng máy chủ Web Demo.")
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Chạy giao diện Web Demo cho ĐT08")
    parser.add_argument("--host", default="127.0.0.1", help="Địa chỉ lắng nghe (mặc định 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Cổng HTTP (mặc định 8000)")
    args = parser.parse_args()
    run_server(host=args.host, port=args.port)


if __name__ == "__main__":
    main()
