"""
Tệp: src/attacks/common_modulus.py
Tác giả: Nguyễn Quốc Tín - MSSV: 3120224145 - Nhóm 06 (ĐT08)
Mô tả:
    Tấn công 2 trên Textbook RSA: Dùng chung modulus n (Common Modulus Attack).
    Giả thiết: Cùng một bản rõ m được mã hóa bằng hai khóa công khai (n, e1) và (n, e2)
    có chung modulus n và gcd(e1, e2) = 1.
    Kẻ tấn công chỉ cần biết n, e1, e2, c1, c2 (KHÔNG cần khóa bí mật d):
    - Dùng Euclid mở rộng tìm s1, s2 sao cho s1*e1 + s2*e2 = 1.
    - Tính m = (c1^s1 * c2^s2) mod n (với số mũ âm s_i < 0, thay c_i^s_i bằng (c_i^(-1))^(-s_i) mod n).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from src.math_utils import extended_gcd, mod_exp, mod_inverse
from src.rsa_core import int_to_bytes


@dataclass
class CommonModulusAttackResult:
    """Kết quả tấn công dùng chung modulus n."""
    success: bool
    s1: int
    s2: int
    recovered_int: Optional[int]
    recovered_text: Optional[str]
    detail: str


def _signed_mod_exp(base: int, exponent: int, modulus: int) -> int:
    """Tính base^exponent mod modulus hỗ trợ cả số mũ âm bằng nghịch đảo modulo."""
    if exponent >= 0:
        return mod_exp(base, exponent, modulus)
    inv_base = mod_inverse(base, modulus)
    return mod_exp(inv_base, -exponent, modulus)


def attack_common_modulus(
    n: int,
    e1: int,
    e2: int,
    c1: int,
    c2: int,
) -> CommonModulusAttackResult:
    """Khôi phục bản rõ m từ hai bản mã c1, c2 mã hóa trên cùng modulus n với gcd(e1, e2) = 1."""
    g, s1, s2 = extended_gcd(e1, e2)
    if g != 1:
        return CommonModulusAttackResult(
            success=False,
            s1=s1,
            s2=s2,
            recovered_int=None,
            recovered_text=None,
            detail=f"Không thể tấn công vì gcd(e1, e2) = {g} != 1.",
        )

    try:
        part1 = _signed_mod_exp(c1, s1, n)
        part2 = _signed_mod_exp(c2, s2, n)
        m = (part1 * part2) % n
    except ValueError as exc:
        return CommonModulusAttackResult(
            success=False,
            s1=s1,
            s2=s2,
            recovered_int=None,
            recovered_text=None,
            detail=f"Tấn công thất bại khi tính nghịch đảo modulo: {exc}",
        )

    text: Optional[str] = None
    try:
        text = int_to_bytes(m).decode("utf-8")
    except (UnicodeDecodeError, ValueError):
        text = None

    return CommonModulusAttackResult(
        success=True,
        s1=s1,
        s2=s2,
        recovered_int=m,
        recovered_text=text,
        detail=f"Tìm được ({s1})*e1 + ({s2})*e2 = 1 và khôi phục bản rõ không cần khóa bí mật d.",
    )
def demo_common_modulus_edge_cases():
    """Thuc nghiem doi chung Common Modulus tren khoa demo."""

    n = 55
    m = 7

    print("=" * 60)
    print("TV3 - DEMO COMMON MODULUS EDGE CASES")
    print("=" * 60)

    # Kich ban 1: gcd(e1, e2) = 1
    e1 = 3
    e2 = 7

    c1 = pow(m, e1, n)
    c2 = pow(m, e2, n)

    print("\n[1] COMMON MODULUS - THANH CONG")
    print("n =", n)
    print("m =", m)
    print("e1 =", e1)
    print("e2 =", e2)
    print("c1 =", c1)
    print("c2 =", c2)

    # Hien thi cac buoc Euclid
    a, b = e2, e1

    print("\n--- CAC BUOC EUCLID ---")

    while b != 0:
        q, r = divmod(a, b)
        print(f"{a} = {b} * {q} + {r}")
        a, b = b, r

    g, s1, s2 = extended_gcd(e1, e2)

    print("\n--- HE SO BEZOUT ---")
    print("GCD =", g)
    print("s1 =", s1)
    print("s2 =", s2)
    print("Kiem tra Bezout =", s1 * e1 + s2 * e2)

    print("\n--- XU LY SO MU AM ---")

    if s1 < 0:
        print("Nghich dao c1 =", mod_inverse(c1, n))

    if s2 < 0:
        print("Nghich dao c2 =", mod_inverse(c2, n))

    part1 = _signed_mod_exp(c1, s1, n)
    part2 = _signed_mod_exp(c2, s2, n)

    print("Part 1 =", part1)
    print("Part 2 =", part2)
    print("Ket qua modulo =", (part1 * part2) % n)

    result1 = attack_common_modulus(n, e1, e2, c1, c2)

    print("Success =", result1.success)
    print("Recovered =", result1.recovered_int)

    # Kich ban 2: gcd(e1, e2) != 1
    e3 = 3
    e4 = 9

    c3 = pow(m, e3, n)
    c4 = pow(m, e4, n)

    print("\n[2] COMMON MODULUS - DOI CHUNG")
    print("n =", n)
    print("m =", m)
    print("e1 =", e3)
    print("e2 =", e4)
    print("c1 =", c3)
    print("c2 =", c4)

    g2, t1, t2 = extended_gcd(e3, e4)

    print("GCD =", g2)
    print("s1 =", t1)
    print("s2 =", t2)
    print("Kiem tra Bezout =", t1 * e3 + t2 * e4)

    result2 = attack_common_modulus(n, e3, e4, c3, c4)

    print("Success =", result2.success)
    print("Recovered =", result2.recovered_int)
    print("Detail =", result2.detail)

    passed = (
        result1.success
        and result1.recovered_int == m
        and not result2.success
        and result2.recovered_int is None
    )

    print("\n" + "=" * 60)
    print("COMPARISON:", "PASS" if passed else "FAIL")

    return {
        "coprime_success": result1,
        "non_coprime_failure": result2,
        "passed": passed,
    }
