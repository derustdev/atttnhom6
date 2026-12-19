"""Đối chiếu hàm TV2 với các hàm nền và ca TC17 của nhóm."""
import unittest
from src import math_utils as math_utils_module
from src.math_utils import (
    mod_exp, extended_gcd, is_probable_prime,
    mod_exp_trace, extended_gcd_trace, miller_rabin_trace
)
from src.rsa_core import validate_rsa_params, encrypt_int, decrypt_int, RSAPublicKey, RSAPrivateKey

class TestTV2(unittest.TestCase):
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


    def test_mod_exp_edges(self):
        for base, exp, modulus in [(-4, 3, 5), (2, 1, 1), (0, 0, 1), (9, 0, 17)]:
            with self.subTest(base=base, exp=exp, modulus=modulus):
                result, steps = mod_exp_trace(base, exp, modulus)
                self.assertEqual(result, pow(base, exp, modulus))
                self.assertTrue(steps)
        for args in [(2, -1, 7), (2, 3, 0)]:
            with self.assertRaises(ValueError):
                mod_exp_trace(*args)

    def test_euclid_signed_zero(self):
        for a,b in [(0,0), (12,0), (0,11), (-240,46), (240,-46),(-240,-46)]:
            g,x,y,steps=extended_gcd_trace(a,b)
            self.assertEqual((g,x,y),extended_gcd(a,b))
            self.assertEqual(a*x+b*y,g)
            self.assertTrue(steps)

    def test_miller_rabin_edges(self):
        for n,expected in [(-1, False), (0,False), (1,False), (2,True),(3,True),(4,False),(5,True),(9,False),(61,True),(53,True)]:
            with self.subTest(n=n):
                result, steps = miller_rabin_trace(n)
                self.assertEqual(result, expected)
                self.assertTrue(steps)

    def test_warnings(self):
        self.assertEqual(len(validate_rsa_params(512,3)), 2)
        self.assertEqual(len(validate_rsa_params(1024,3)),1)
        self.assertEqual(len(validate_rsa_params(512,65537)),1)
        self.assertEqual(validate_rsa_params(2048,65537),[])
        for args in [(15,3),(1024,2),(1024,4),(1024,1),(1024.0,3)]:
            with self.assertRaises(ValueError):
                validate_rsa_params(*args)

    def test_rsa_hand_example(self):
        p,q,e,m=61,53,17,65
        n=p*q
        phi=(p-1)*(q-1)
        g,x,y,_=extended_gcd_trace(e,phi)
        self.assertEqual(g,1)
        d=x%phi
        self.assertEqual((n,phi,d),(3233,3120,2753))
        c,enc_steps=mod_exp_trace(m,e,n)
        self.assertEqual(c,2790)
        self.assertEqual(c,encrypt_int(m,RSAPublicKey(n,e)))
        plain,dec_steps=mod_exp_trace(c,d,n)
        self.assertEqual(plain,m)
        self.assertEqual(plain,decrypt_int(c,RSAPrivateKey(n,d,p,q)))
        self.assertTrue(enc_steps and dec_steps)

if __name__ == "__main__":
    unittest.main(verbosity=2)

