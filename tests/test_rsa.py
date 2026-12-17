"""
Tệp: tests/test_rsa.py
Tác giả: Phan Van Hop - 3120224064 (TV5, @kurunetwork) - Nhóm 06 (ĐT08)
Mô tả:
    Bộ 20 trường hợp kiểm thử (TC01–TC20) cho Đề tài 8 (ĐT08):
    - Kiểm thử chuẩn (so khớp hàm chuẩn Python, ví dụ tính tay sách Mark Stamp Ch.4,
      hợp số Carmichael cho Miller-Rabin, 3 kịch bản tấn công trên Textbook RSA).
    - Kiểm thử biên & lỗi (thông điệp rỗng, thông điệp quá lớn m >= n, sai khóa,
      sai nhãn, sửa 1 byte bản mã RSA-OAEP, bản mã rỗng hoặc thiếu byte).
    - Kiểm thử phòng thủ (RSA-OAEP chặn tấn công e = 3 và đảm bảo tính ngẫu nhiên).
    - TC16–TC20 (TV5 bổ sung): đối chiếu chéo RSA-OAEP với thư viện chuẩn `cryptography`
      (OAEP SHA-256 + MGF1 theo RFC 8017; nguồn đối chiếu: thư viện pyca/cryptography), kiểm thử hàm *_trace (TV2), kịch bản
      tấn công thất bại (TV3), Fermat & Pollard p-1 (TV4) và các endpoint HTTP của server.py.
      TC17 và phần Pollard p-1 của TC19 tự bỏ qua (skip) khi nhánh TV2/TV4 chưa được merge;
      TC18 chỉ gọi thêm hàm demo của TV3 nếu chúng có mặt.

Chạy bằng lệnh:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import src.attacks.common_modulus as common_modulus_module
import src.attacks.factoring as factoring_module
import src.attacks.small_e as small_e_module
import src.math_utils as math_utils_module
from src.attacks.common_modulus import attack_common_modulus
from src.attacks.factoring import factor_modulus, fermat_factor, recover_private_key_from_factors
from src.attacks.small_e import attack_hastad_broadcast, attack_small_e_direct
from src.math_utils import extended_gcd, generate_prime, is_probable_prime, mod_exp, mod_inverse
from src.rsa_core import (
    RSAPrivateKey,
    RSAPublicKey,
    bytes_to_int,
    decrypt_int,
    decrypt_text,
    encrypt_int,
    encrypt_text,
    generate_keypair,
    load_demo_keypair,
    save_demo_keypair,
)
from src.rsa_defense import (
    _OAEP_DECRYPT_ERROR,
    HAS_CRYPTOGRAPHY,
    generate_secure_rsa_keypair,
    oaep_decrypt,
    oaep_encrypt,
    verify_with_cryptography_library,
)


class TestDT08RSA(unittest.TestCase):
    """20 trường hợp kiểm thử chuẩn, biên, lỗi và tấn công/phòng thủ."""

    def test_tc01_mod_exp_matches_python_builtin_pow(self) -> None:
        """TC01 (Chuẩn): Bình phương và nhân khớp 100% với pow(base, exp, mod) của Python."""
        vectors = [
            (3, 13, 17),
            (65, 17, 3233),
            (2790, 2753, 3233),
            (123456789, 65537, 98765432101),
            (0, 5, 13),
            (7, 0, 13),
        ]
        for base, exp, mod in vectors:
            self.assertEqual(mod_exp(base, exp, mod), pow(base, exp, mod))

    def test_tc02_extended_gcd_and_mod_inverse(self) -> None:
        """TC02 (Chuẩn): Euclid mở rộng & nghịch đảo modulo khớp ví dụ tính tay (p=61, q=53)."""
        g, x, y = extended_gcd(17, 3120)
        self.assertEqual(g, 1)
        self.assertEqual(17 * x + 3120 * y, 1)
        d = mod_inverse(17, 3120)
        self.assertEqual(d, 2753)
        self.assertEqual((17 * d) % 3120, 1)

    def test_tc03_miller_rabin_primes_and_carmichael_numbers(self) -> None:
        """TC03 (Chuẩn): Miller-Rabin nhận đúng số nguyên tố và loại bỏ hợp số Carmichael."""
        known_primes = [2, 3, 5, 17, 53, 61, 65537, 104729, 2147483647]
        for p in known_primes:
            self.assertTrue(is_probable_prime(p), f"{p} phải là số nguyên tố")

        # Các hợp số Carmichael (561, 1105, 1729, 2465, 2821) thường đánh lừa phép thử Fermat
        carmichael_and_composites = [0, 1, 4, 9, 15, 561, 1105, 1729, 2465, 2821, 6601]
        for c in carmichael_and_composites:
            self.assertFalse(is_probable_prime(c), f"{c} là hợp số, không được nhận là nguyên tố")

    def test_tc04_generate_prime_exact_bit_length(self) -> None:
        """TC04 (Chuẩn): Sinh số nguyên tố bằng secrets đạt đúng độ dài bit yêu cầu."""
        for bits in (16, 32, 64, 128, 256):
            p = generate_prime(bits)
            self.assertEqual(p.bit_length(), bits)
            self.assertTrue(is_probable_prime(p))

    def test_tc05_textbook_rsa_encrypt_decrypt_roundtrip(self) -> None:
        """TC05 (Chuẩn): Sinh khóa 512-bit, mã hóa và giải mã chuỗi UTF-8 khớp bản rõ."""
        kp = generate_keypair(bits=512, e=65537)
        plaintext = "An toan thong tin - DT08 RSA!"
        ct = encrypt_text(plaintext, kp.public_key)
        self.assertEqual(decrypt_text(ct, kp.private_key), plaintext)

    def test_tc06_attack_small_e3_direct(self) -> None:
        """TC06 (Tấn công 1A): Phá Textbook RSA với e = 3 khi m^3 < n bằng căn bậc 3."""
        kp = generate_keypair(bits=512, e=3)
        msg = "SHORT_E3"
        ct = encrypt_text(msg, kp.public_key)
        res = attack_small_e_direct(ct, e=3)
        self.assertTrue(res.success)
        self.assertEqual(res.recovered_text, msg)

    def test_tc07_attack_hastad_broadcast_e3(self) -> None:
        """TC07 (Tấn công 1B): Phá Håstad Broadcast Attack bằng CRT khi gửi cùng m cho 3 người (e = 3)."""
        kps = [generate_keypair(bits=256, e=3) for _ in range(3)]
        msg = "Broadcast message >= n^(1/3)!"
        cts = [encrypt_text(msg, kp.public_key) for kp in kps]
        res = attack_hastad_broadcast(cts, [kp.public_key for kp in kps], e=3)
        self.assertTrue(res.success)
        self.assertEqual(res.recovered_text, msg)

    def test_tc08_attack_common_modulus(self) -> None:
        """TC08 (Tấn công 2): Phá Textbook RSA dùng chung modulus n với hai mũ e1, e2 nguyên tố cùng nhau."""
        kp = generate_keypair(bits=512, e=17)
        n = kp.public_key.n
        phi = (kp.private_key.p - 1) * (kp.private_key.q - 1)
        e1, e2 = 17, 65537
        while extended_gcd(e2, phi)[0] != 1 or extended_gcd(e1, e2)[0] != 1:
            e2 += 2

        msg = "COMMON_MODULUS"
        c1 = encrypt_text(msg, RSAPublicKey(n=n, e=e1))
        c2 = encrypt_text(msg, RSAPublicKey(n=n, e=e2))
        res = attack_common_modulus(n, e1, e2, c1, c2)
        self.assertTrue(res.success)
        self.assertEqual(res.recovered_text, msg)

    def test_tc09_attack_factoring_short_key_and_fermat(self) -> None:
        """TC09 (Tấn công 3): Phân tích thừa số khóa 48-bit (Pollard's Rho) và p, q gần nhau (Fermat)."""
        kp = generate_keypair(bits=48, e=65537)
        m = 987654321
        c = encrypt_int(m, kp.public_key)
        fac = factor_modulus(kp.public_key.n, method="pollard_rho", timeout_seconds=5.0)
        self.assertTrue(fac.success)
        assert fac.p is not None and fac.q is not None
        recovered_priv = recover_private_key_from_factors(kp.public_key, fac.p, fac.q)
        self.assertEqual(decrypt_int(c, recovered_priv), m)

        # Kiểm thử thêm Fermat với 2 số nguyên tố gần nhau: 1000003 * 1000033
        f_pair = fermat_factor(1000003 * 1000033)
        self.assertEqual(f_pair, (1000003, 1000033))

    def test_tc10_defense_oaep_blocks_small_e_and_is_randomized(self) -> None:
        """TC10 (Phòng thủ): Trước phòng thủ tấn công e = 3 thành công; sau khi dùng RSA-OAEP thì thất bại."""
        kp = generate_keypair(bits=1024, e=3)
        msg = b"SHORT_E3"

        # Trước phòng thủ: Textbook RSA cùng khóa, cùng bản rõ -> căn bậc 3 khôi phục được.
        before = attack_small_e_direct(encrypt_text(msg.decode(), kp.public_key), e=3)
        self.assertTrue(before.success)
        self.assertEqual(before.recovered_text, msg.decode())

        # Sau phòng thủ: OAEP ngẫu nhiên hóa và đệm đầy khối -> tấn công thất bại.
        ct1 = oaep_encrypt(msg, kp.public_key)
        ct2 = oaep_encrypt(msg, kp.public_key)
        self.assertNotEqual(ct1, ct2)
        self.assertEqual(oaep_decrypt(ct1, kp.private_key), msg)
        self.assertEqual(oaep_decrypt(ct2, kp.private_key), msg)

        res = attack_small_e_direct(bytes_to_int(ct1), e=3)
        self.assertFalse(res.success)

    def test_tc11_edge_empty_message_rejected(self) -> None:
        """TC11 (Biên): Thông điệp rỗng phải bị từ chối bằng ValueError."""
        kp = generate_keypair(bits=512, e=65537)
        with self.assertRaises(ValueError):
            encrypt_text("", kp.public_key)
        with self.assertRaises(ValueError):
            oaep_encrypt(b"", kp.public_key)

    def test_tc12_edge_message_too_large_rejected(self) -> None:
        """TC12 (Biên): Thông điệp lớn hơn modulus n (hoặc vượt giới hạn OAEP) phải báo lỗi."""
        kp = generate_keypair(bits=512, e=65537)
        with self.assertRaises(ValueError):
            encrypt_int(kp.public_key.n, kp.public_key)
        with self.assertRaises(ValueError):
            encrypt_text("A" * 100, kp.public_key)

        # Giới hạn OAEP-SHA256 với khóa 1024 bit: k - 2*hLen - 2 = 128 - 64 - 2 = 62 byte.
        kp1024 = generate_keypair(bits=1024, e=65537)
        self.assertEqual(oaep_decrypt(oaep_encrypt(b"x" * 62, kp1024.public_key), kp1024.private_key), b"x" * 62)
        with self.assertRaises(ValueError):
            oaep_encrypt(b"x" * 63, kp1024.public_key)
        # Khóa "an toàn" dưới 1024 bit bị từ chối.
        with self.assertRaises(ValueError):
            generate_secure_rsa_keypair(bits=512)

    def test_tc13_error_wrong_private_key_fails(self) -> None:
        """TC13 (Lỗi): Sai khóa, sai nhãn, bản mã rỗng/thiếu byte đều báo cùng một lỗi OAEP chung."""
        kp1 = generate_keypair(bits=1024, e=65537)
        kp2 = generate_keypair(bits=1024, e=65537)
        ct = oaep_encrypt(b"Top Secret", kp1.public_key, label=b"L1")
        bad_cases = {
            "sai_khoa": (ct, kp2.private_key, b"L1"),
            "sai_nhan": (ct, kp1.private_key, b"L2"),
            "ban_ma_rong": (b"", kp1.private_key, b"L1"),
            "thieu_1_byte": (ct[:-1], kp1.private_key, b"L1"),
        }
        for name, (c, priv, label) in bad_cases.items():
            with self.subTest(case=name):
                with self.assertRaises(ValueError) as ctx:
                    oaep_decrypt(c, priv, label=label)
                self.assertEqual(str(ctx.exception), _OAEP_DECRYPT_ERROR)

    def test_tc14_error_tamper_one_byte_detected_by_oaep(self) -> None:
        """TC14 (Lỗi): Sửa 1 byte trên bản mã OAEP phải bị phát hiện và từ chối."""
        kp = generate_keypair(bits=1024, e=65537)
        ct = bytearray(oaep_encrypt(b"Integrity check", kp.public_key))
        ct[len(ct) // 2] ^= 0xFF
        with self.assertRaises(ValueError):
            oaep_decrypt(bytes(ct), kp.private_key)

    def test_tc15_save_and_load_demo_keypair_no_hardcode(self) -> None:
        """TC15 (An toàn): Lưu và nạp khóa demo qua JSON hoạt động chính xác, không hard-code khóa."""
        kp = generate_keypair(bits=512, e=65537)
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = Path(tmpdir) / "demo_test_key.json"
            save_demo_keypair(kp, key_path, label="unit_test")
            loaded = load_demo_keypair(key_path)
            self.assertEqual(loaded.public_key, kp.public_key)
            self.assertEqual(loaded.private_key, kp.private_key)

    # ------------------------------------------------------------------
    # TC16–TC20: TV5 (Phan Van Hop - 3120224064) bổ sung
    # ------------------------------------------------------------------

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "Cần cài `cryptography` (pip install -r requirements.txt).")
    def test_tc16_oaep_cross_check_with_cryptography_library(self) -> None:
        """TC16 (Chuẩn): RSA-OAEP tự cài khớp thư viện chuẩn `cryptography` theo cả hai chiều (RFC 8017)."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa

        kp = generate_keypair(bits=1024, e=65537)
        msg = "Nhóm 06 - ĐT08 - TC16".encode("utf-8")

        # Chiều 1: thư viện chuẩn mã hóa -> OAEP tự cài giải mã.
        self.assertTrue(verify_with_cryptography_library(msg, kp))

        # Chiều 2: OAEP tự cài mã hóa -> thư viện chuẩn giải mã (dựng khóa bí mật từ p, q, d).
        pub, priv = kp.public_key, kp.private_key
        lib_private_key = rsa.RSAPrivateNumbers(
            p=priv.p,
            q=priv.q,
            d=priv.d,
            dmp1=rsa.rsa_crt_dmp1(priv.d, priv.p),
            dmq1=rsa.rsa_crt_dmq1(priv.d, priv.q),
            iqmp=rsa.rsa_crt_iqmp(priv.p, priv.q),
            public_numbers=rsa.RSAPublicNumbers(e=pub.e, n=pub.n),
        ).private_key()
        oaep_sha256 = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        self.assertEqual(lib_private_key.decrypt(oaep_encrypt(msg, pub), oaep_sha256), msg)

    def test_tc17_trace_functions_match_main_functions(self) -> None:
        """TC17 (Chuẩn): Các hàm *_trace của TV2 trả kết quả khớp hàm chính và có ghi lại từng bước."""
        mod_exp_trace = getattr(math_utils_module, "mod_exp_trace", None)
        extended_gcd_trace = getattr(math_utils_module, "extended_gcd_trace", None)
        miller_rabin_trace = getattr(math_utils_module, "miller_rabin_trace", None)
        if not any((mod_exp_trace, extended_gcd_trace, miller_rabin_trace)):
            self.skipTest("Nhánh TV2 (mod_exp_trace / extended_gcd_trace / miller_rabin_trace) chưa được merge.")
        # Đã có ít nhất 1 hàm thì cả 3 phải có, tránh bỏ sót âm thầm khi merge thiếu.
        for name, fn in (("mod_exp_trace", mod_exp_trace), ("extended_gcd_trace", extended_gcd_trace), ("miller_rabin_trace", miller_rabin_trace)):
            self.assertIsNotNone(fn, f"Thiếu hàm {name} của TV2.")

        if mod_exp_trace:
            for base, exp, mod in [(65, 17, 3233), (2790, 2753, 3233), (7, 0, 13), (123456789, 65537, 98765432101)]:
                with self.subTest(fn="mod_exp_trace", base=base, exp=exp, mod=mod):
                    result, steps = mod_exp_trace(base, exp, mod)
                    self.assertEqual(result, mod_exp(base, exp, mod))
                    self.assertIsInstance(steps, list)
                    self.assertTrue(steps, "mod_exp_trace phải ghi lại ít nhất 1 bước.")

        if extended_gcd_trace:
            for a, b in [(17, 3120), (240, 46), (65537, 3233)]:
                with self.subTest(fn="extended_gcd_trace", a=a, b=b):
                    g, x, y, table = extended_gcd_trace(a, b)
                    self.assertEqual((g, x, y), extended_gcd(a, b))
                    self.assertEqual(a * x + b * y, g)
                    self.assertTrue(table)

        if miller_rabin_trace:
            # 561, 1105, 1729 là hợp số Carmichael; các số còn lại là số nguyên tố hoặc hợp số thường.
            for n in [3, 61, 53, 7919, 65537, 561, 1105, 1729, 3233, 10007 * 10009]:
                with self.subTest(fn="miller_rabin_trace", n=n):
                    is_prime, rounds = miller_rabin_trace(n)
                    self.assertEqual(is_prime, is_probable_prime(n))
                    self.assertIsInstance(rounds, list)
                    self.assertTrue(rounds, "miller_rabin_trace phải ghi lại ít nhất 1 vòng.")

    def test_tc18_attack_failure_scenarios(self) -> None:
        """TC18 (Tấn công thất bại): e = 3 khi m^3 >= n và common modulus khi gcd(e1, e2) != 1 đều không phá được."""
        kp = generate_keypair(bits=512, e=3)
        n = kp.public_key.n

        # Tấn công 1A thất bại: m đủ lớn để m^3 >= n, chỉ gửi cho 1 người nhận -> không lấy căn bậc 3 trực tiếp được.
        m_large = n - 123456789
        self.assertGreaterEqual(m_large**3, n)
        res_small_e = attack_small_e_direct(encrypt_int(m_large, kp.public_key), e=3)
        self.assertFalse(res_small_e.success)

        # Tấn công 2 thất bại: gcd(e1, e2) = 3 != 1 -> không tồn tại s1, s2 với e1*s1 + e2*s2 = 1.
        m = 0x4E484F4D3036  # "NHOM06"
        e1, e2 = 6, 9
        res_common = attack_common_modulus(n, e1, e2, pow(m, e1, n), pow(m, e2, n))
        self.assertFalse(res_common.success)

        # Hàm demo của TV3 (nếu nhánh TV3 đã merge) phải chạy trọn vẹn không lỗi.
        demos = [
            getattr(small_e_module, "demo_small_e_comparison", None),
            getattr(common_modulus_module, "demo_common_modulus_edge_cases", None),
        ]
        for demo in filter(None, demos):
            with self.subTest(demo=demo.__name__):
                demo()

    def test_tc19_fermat_close_primes_and_pollard_p_minus_1(self) -> None:
        """TC19 (Tấn công 3): Fermat phá nhanh khi p, q gần nhau; Pollard p-1 (TV4) phá khi p-1 trơn."""
        # Fermat: q là số nguyên tố kế tiếp sau p (|p - q| rất nhỏ).
        p = generate_prime(32)
        q = p + 2
        while not is_probable_prime(q):
            q += 2
        t0 = time.perf_counter()
        factors = fermat_factor(p * q)
        elapsed = time.perf_counter() - t0
        self.assertIsNotNone(factors)
        self.assertEqual(set(factors), {p, q})
        # Fermat với p, q kế nhau chỉ cần ~1 vòng lặp; ngưỡng 2 giây để không fail giả khi máy chấm chậm.
        self.assertLess(elapsed, 2.0)

        demo_fermat = getattr(factoring_module, "demo_fermat_close_primes", None)
        pollard = getattr(factoring_module, "pollards_p_minus_1", None)
        if demo_fermat:
            with self.subTest(fn="demo_fermat_close_primes"):
                demo_fermat(bits=64)
        if pollard is None:
            self.skipTest("Fermat đạt; nhánh TV4 (pollards_p_minus_1) chưa được merge nên chưa kiểm Pollard p-1.")

        # p_smooth - 1 = 30030 * k (mọi thừa số nguyên tố < 10000) -> Pollard p-1 với bound 10000 phải tìm ra.
        k = 1
        while not is_probable_prime(30030 * k + 1):
            k += 1
        p_smooth = 30030 * k + 1
        # q_safe = 2r + 1 với r nguyên tố lớn (> 10000) -> q_safe - 1 không trơn.
        for _ in range(100000):
            r = generate_prime(24)
            if is_probable_prime(2 * r + 1):
                q_safe = 2 * r + 1
                break
        else:
            self.fail("Không tìm được số nguyên tố an toàn 25 bit để dựng n.")
        n = p_smooth * q_safe
        out = pollard(n, bound=10000)
        found = [v for v in (out if isinstance(out, (tuple, list)) else [out]) if isinstance(v, int)]
        self.assertTrue(any(1 < f < n and n % f == 0 for f in found), f"Pollard p-1 không tìm ra thừa số: {out!r}")

    def test_tc20_http_api_status_codes(self) -> None:
        """TC20 (API): server.py trả 200 OK với yêu cầu hợp lệ, 400 với tham số/JSON sai, 404 với endpoint lạ."""
        import server

        httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.DT08RequestHandler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{httpd.server_address[1]}"

        def call(method: str, path: str, body: bytes | None = None) -> tuple[int, dict]:
            req = urllib.request.Request(base + path, data=body, method=method, headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    raw = resp.read()
                    status = resp.status
            except urllib.error.HTTPError as err:
                with err:
                    raw = err.read()
                    status = err.code
            try:
                return status, json.loads(raw.decode("utf-8"))
            except ValueError:
                return status, {}

        try:
            status, _ = call("GET", "/")
            self.assertEqual(status, 200)

            status, data = call("POST", "/api/rsa/demo", json.dumps({"bits": 256, "plaintext": "TC20"}).encode())
            self.assertEqual(status, 200)
            self.assertTrue(data.get("verified"))

            # Khóa 64 bit nằm ngoài khoảng cho phép 128–2048 -> 400.
            status, data = call("POST", "/api/rsa/demo", json.dumps({"bits": 64}).encode())
            self.assertEqual(status, 400)
            self.assertIn("error", data)

            # OAEP yêu cầu khóa >= 1024 bit -> 400.
            status, _ = call("POST", "/api/defense/oaep", json.dumps({"bits": 512}).encode())
            self.assertEqual(status, 400)

            # Thân yêu cầu không phải JSON hợp lệ -> 400.
            status, _ = call("POST", "/api/rsa/demo", b"khong-phai-json")
            self.assertEqual(status, 400)

            status, _ = call("POST", "/api/khong-ton-tai", b"{}")
            self.assertEqual(status, 404)
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
