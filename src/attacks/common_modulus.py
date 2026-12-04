"""
Tệp: src/attacks/common_modulus.py
Tác giả: Thành viên 3 - Nhóm 06 (ĐT08)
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
