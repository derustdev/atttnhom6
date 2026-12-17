"""
Tệp: src/attacks/small_e.py
Tác giả: Nguyễn Quốc Tín- MSSV: 3120224145 - Nhóm 06 (ĐT08)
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
def demo_small_e_comparison():
    """So sánh 3 kịch bản Small-e trên dữ liệu demo."""
    e = 3

    public_keys = [
        RSAPublicKey(n=55, e=e),
        RSAPublicKey(n=391, e=e),
        RSAPublicKey(n=1189, e=e),
    ]

    print("=" * 60)
    print("TV3 - DEMO SMALL-E COMPARISON")
    print("=" * 60)

    # Kịch bản 1: m^3 < n
    m1 = 3
    n = public_keys[0].n
    c1 = pow(m1, e, n)

    result1 = attack_small_e_direct(c1, e)

    print("\n[1] SMALL-E TRUC TIEP")
    print("m =", m1)
    print("n =", n)
    print("m^3 =", m1 ** e)
    print("Ciphertext =", c1)
    print("Success =", result1.success)
    print("Recovered =", result1.recovered_int)

    # Kịch bản 2: m^3 >= n, một người nhận
    m2 = 20
    c2 = pow(m2, e, n)

    result2 = attack_small_e_direct(c2, e)

    print("\n[2] MOT NGUOI NHAN - DOI CHUNG")
    print("m =", m2)
    print("n =", n)
    print("m^3 =", m2 ** e)
    print("Ciphertext =", c2)
    print("Success =", result2.success)
    print("Recovered =", result2.recovered_int)

    # Kịch bản 3: Håstad Broadcast
    ciphertexts = [
        pow(m2, e, key.n)
        for key in public_keys
    ]

    result3 = attack_hastad_broadcast(
        ciphertexts, public_keys, e
    )

    print("\n[3] HASTAD BROADCAST")
    print("m =", m2)
    print("Moduli =", [key.n for key in public_keys])
    print("Ciphertexts =", ciphertexts)

    # Hien thi chi tiet CRT tren du lieu demo
    moduli = [key.n for key in public_keys]

    N = 1
    for modulus in moduli:
        N *= modulus

    print("\n--- CHI TIET CAC BUOC CRT ---")
    print("N =", N)

    total = 0

    for i, (c, modulus) in enumerate(
        zip(ciphertexts, moduli), start=1
    ):
        Ni = N // modulus
        inverse = mod_inverse(Ni, modulus)
        term = c * Ni * inverse

        print(f"\nNguoi nhan {i}:")
        print("n_i =", modulus)
        print("c_i =", c)
        print("N_i =", Ni)
        print("Nghich dao modulo =", inverse)
        print("Thanh phan CRT =", term)

        total += term

    combined = total % N
    root, exact = integer_nth_root(combined, e)

    print("\nTong CRT =", total)
    print("CRT mod N =", combined)
    print("Can bac 3 =", root)
    print("Can nguyen chinh xac =", exact)

    print("Success =", result3.success)
    print("Recovered =", result3.recovered_int)

    print("\n" + "=" * 60)

    passed = (
        result1.success
        and result1.recovered_int == m1
        and not result2.success
        and result3.success
        and result3.recovered_int == m2
    )

    print("COMPARISON:", "PASS" if passed else "FAIL")

    return {
        "direct_success": result1,
        "direct_failure": result2,
        "broadcast_success": result3,
        "passed": passed,
    }
