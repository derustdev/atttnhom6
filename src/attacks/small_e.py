"""
Tệp: src/attacks/small_e.py
Tác giả: Thành viên 3 - Nhóm 06 (ĐT08)
Mô tả:
    Tấn công 1 trên Textbook RSA: Số mũ công khai nhỏ (e = 3).
    Bao gồm 2 kịch bản:
    - Kịch bản 1A (Trực tiếp): Khi bản rõ ngắn sao cho m^3 < n, phép mod n không xảy ra
      nên c = m^3. Kẻ tấn công chỉ cần lấy căn bậc 3 nguyên của c là khôi phục được m.
    - Kịch bản 1B (Håstad's Broadcast Attack): Khi cùng một bản rõ m (dù m^3 >= n) được
      gửi cho 3 người nhận có modulus n1, n2, n3 đôi một nguyên tố cùng nhau và cùng e = 3.
      Dùng Định lý số dư Trung Hoa (CRT) tìm M = m^3 mod (n1*n2*n3) = m^3 rồi lấy căn bậc 3.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from src.math_utils import gcd, integer_nth_root, mod_inverse
from src.rsa_core import RSAPublicKey, int_to_bytes


@dataclass
class SmallEAttackResult:
    """Kết quả tấn công mũ công khai nhỏ e = 3."""
    success: bool
    recovered_int: Optional[int]
    recovered_text: Optional[str]
    method: str
    detail: str


def attack_small_e_direct(ciphertext: int, e: int = 3) -> SmallEAttackResult:
    """Khôi phục bản rõ trực tiếp khi m^e < n bằng cách lấy căn bậc e nguyên của c."""
    if e < 2:
        raise ValueError("Số mũ e phải >= 2.")
    root, exact = integer_nth_root(ciphertext, e)
    if not exact:
        return SmallEAttackResult(
            success=False,
            recovered_int=None,
            recovered_text=None,
            method="Direct e-th root",
            detail="c không phải là lũy thừa bậc e đúng (m^e >= n hoặc đã dùng padding OAEP).",
        )

    text: Optional[str] = None
    try:
        text = int_to_bytes(root).decode("utf-8")
    except (UnicodeDecodeError, ValueError):
        text = None

    return SmallEAttackResult(
        success=True,
        recovered_int=root,
        recovered_text=text,
        method="Direct e-th root",
        detail=f"Khôi phục thành công bản rõ vì m^{e} < n (không xảy ra phép lấy dư mod n).",
    )


def _chinese_remainder_theorem(remainders: Sequence[int], moduli: Sequence[int]) -> Tuple[int, int]:
    """Giải hệ đồng dư x ≡ r_i (mod n_i) bằng Định lý số dư Trung Hoa (CRT)."""
    if len(remainders) != len(moduli) or not remainders:
        raise ValueError("Danh sách số dư và modulus phải cùng độ dài và khác rỗng.")

    prod = 1
    for n_i in moduli:
        prod *= n_i

    total = 0
    for r_i, n_i in zip(remainders, moduli):
        p_i = prod // n_i
        inv = mod_inverse(p_i, n_i)
        total = (total + r_i * p_i * inv) % prod

    return total, prod


def attack_hastad_broadcast(
    ciphertexts: Sequence[int],
    public_keys: Sequence[RSAPublicKey],
    e: int = 3,
) -> SmallEAttackResult:
    """Tấn công Håstad's Broadcast khi gửi cùng bản rõ m cho e người nhận dùng cùng mũ e."""
    if len(ciphertexts) < e or len(public_keys) < e:
        raise ValueError(f"Cần ít nhất {e} cặp (ciphertext, public_key) cho tấn công Broadcast với e = {e}.")

    moduli: List[int] = [pk.n for pk in public_keys[:e]]
    c_list: List[int] = list(ciphertexts[:e])

    for i in range(len(moduli)):
        for j in range(i + 1, len(moduli)):
            if gcd(moduli[i], moduli[j]) != 1:
                raise ValueError("Các modulus n_i phải đôi một nguyên tố cùng nhau cho CRT.")

    combined_c, _ = _chinese_remainder_theorem(c_list, moduli)
    root, exact = integer_nth_root(combined_c, e)
    if not exact:
        return SmallEAttackResult(
            success=False,
            recovered_int=None,
            recovered_text=None,
            method="Hastad Broadcast (CRT)",
            detail="Không khôi phục được bản rõ (các bản rõ có thể đã khác nhau nhờ đệm ngẫu nhiên OAEP).",
        )

    text: Optional[str] = None
    try:
        text = int_to_bytes(root).decode("utf-8")
    except (UnicodeDecodeError, ValueError):
        text = None

    return SmallEAttackResult(
        success=True,
        recovered_int=root,
        recovered_text=text,
        method="Hastad Broadcast (CRT)",
        detail=f"Khôi phục thành công bản rõ từ {e} bản mã bằng Định lý số dư Trung Hoa + căn bậc {e}.",
    )
