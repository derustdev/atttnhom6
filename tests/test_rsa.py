"""
Tệp: tests/test_rsa.py
Tác giả: Thành viên 5 - Nhóm 06 (ĐT08)
Mô tả:
    Bộ 15 trường hợp kiểm thử (TC01–TC15) cho Đề tài 8 (ĐT08):
    - Kiểm thử chuẩn (so khớp hàm chuẩn Python, ví dụ tính tay sách Mark Stamp Ch.4,
      hợp số Carmichael cho Miller-Rabin, 3 kịch bản tấn công trên Textbook RSA).
    - Kiểm thử biên & lỗi (thông điệp rỗng, thông điệp quá lớn m >= n, sai khóa,
      sửa 1 byte bản mã trên Textbook RSA và RSA-OAEP, đầu vào không hợp lệ).
    - Kiểm thử phòng thủ (RSA-OAEP chặn tấn công e = 3 và đảm bảo tính ngẫu nhiên).

Chạy bằng lệnh:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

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
from src.rsa_defense import oaep_decrypt, oaep_encrypt


class TestDT08RSA(unittest.TestCase):
    """15 trường hợp kiểm thử chuẩn, biên, lỗi và tấn công/phòng thủ."""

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
        """TC10 (Phòng thủ): RSA-OAEP sinh bản mã khác nhau mỗi lần và chặn tấn công e = 3."""
        kp = generate_keypair(bits=1024, e=3)
        msg = b"SHORT_E3"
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

    def test_tc13_error_wrong_private_key_fails(self) -> None:
        """TC13 (Lỗi): Giải mã bằng sai khóa bí mật phải không ra bản rõ gốc / báo lỗi OAEP."""
        kp1 = generate_keypair(bits=1024, e=65537)
        kp2 = generate_keypair(bits=1024, e=65537)
        ct = oaep_encrypt(b"Top Secret", kp1.public_key)
        with self.assertRaises(ValueError):
            oaep_decrypt(ct, kp2.private_key)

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


if __name__ == "__main__":
    unittest.main()
