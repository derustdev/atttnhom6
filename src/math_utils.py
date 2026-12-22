"""
Tệp: src/math_utils.py
Tác giả: Nguyễn Tuấn Nhật Thanh - 3120224132 (@NTNThanh0609) - TV2, Nhóm 06 (ĐT08)
Mô tả:
    Cài đặt từ đầu các thuật toán số học cốt lõi cho hệ mật RSA:
    1. Bình phương và nhân (Square-and-Multiply) cho lũy thừa modulo.
    2. Thuật toán Euclid mở rộng (Extended Euclidean Algorithm) & nghịch đảo modulo.
    3. Kiểm tra tính nguyên tố xác suất Miller-Rabin & sinh số nguyên tố an toàn
       bằng nguồn ngẫu nhiên mật mã `secrets` (tuyệt đối không dùng `random`).
    4. Căn bậc k nguyên chính xác (phục vụ tấn công mũ công khai nhỏ e = 3).
"""

from __future__ import annotations

import secrets
from typing import Tuple

# Danh sách các số nguyên tố nhỏ dùng để sàng lọc nhanh trước khi chạy Miller-Rabin
_SMALL_PRIMES: Tuple[int, ...] = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53,
    59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113,
    127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181,
    191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251,
)


def mod_exp(base: int, exponent: int, modulus: int) -> int:
    """Tính (base^exponent) mod modulus bằng thuật toán Bình phương và Nhân (Square-and-Multiply).

    Độ phức tạp thời gian: O(log(exponent)) phép nhân modulo.

    Args:
        base: Cơ số nguyên.
        exponent: Số mũ nguyên không âm.
        modulus: Modulo nguyên dương (> 0).

    Returns:
        Giá trị nguyên trong đoạn [0, modulus - 1].

    Raises:
        ValueError: Nếu modulus <= 0 hoặc exponent < 0.
    """
    if modulus <= 0:
        raise ValueError("Modulo phải là số nguyên dương.")
    if exponent < 0:
        raise ValueError("Số mũ phải không âm (với số mũ âm hãy dùng nghịch đảo modulo).")
    if modulus == 1:
        return 0

    result = 1
    current_base = base % modulus
    exp = exponent

    while exp > 0:
        if exp & 1:
            result = (result * current_base) % modulus
        current_base = (current_base * current_base) % modulus
        exp >>= 1

    return result


def gcd(a: int, b: int) -> int:
    """Tính ước chung lớn nhất (ƯCLN) của hai số nguyên bằng thuật toán Euclid."""
    a, b = abs(a), abs(b)
    while b != 0:
        a, b = b, a % b
    return a


def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """Thuật toán Euclid mở rộng (phiên bản lặp, tránh giới hạn đệ quy với số lớn).

    Tìm bộ (g, x, y) sao cho: a*x + b*y = g = gcd(a, b).

    Args:
        a: Số nguyên thứ nhất.
        b: Số nguyên thứ hai.

    Returns:
        Bộ (g, x, y) thỏa mãn a*x + b*y = g >= 0.
    """
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t

    if old_r < 0:
        return -old_r, -old_s, -old_t
    return old_r, old_s, old_t


def mod_inverse(a: int, modulus: int) -> int:
    """Tìm nghịch đảo modulo của `a` theo `modulus`: (a * x) ≡ 1 (mod modulus).

    Args:
        a: Số nguyên cần tìm nghịch đảo.
        modulus: Modulo nguyên dương (> 1).

    Returns:
        Số nguyên x trong đoạn [1, modulus - 1].

    Raises:
        ValueError: Nếu modulus <= 1 hoặc gcd(a, modulus) != 1.
    """
    if modulus <= 1:
        raise ValueError("Modulo phải lớn hơn 1.")
    g, x, _ = extended_gcd(a % modulus, modulus)
    if g != 1:
        raise ValueError("Không tồn tại nghịch đảo modulo vì hai số không nguyên tố cùng nhau.")
    return x % modulus


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Kiểm tra tính nguyên tố bằng thuật toán xác suất Miller-Rabin.

    Với `rounds = 40`, xác suất nhận nhầm hợp số thành số nguyên tố <= 4^(-40) ≈ 2^(-80).
    Sử dụng `secrets.randbelow` để chọn cơ số ngẫu nhiên an toàn.

    Args:
        n: Số nguyên cần kiểm tra.
        rounds: Số vòng lặp Miller-Rabin (mặc định 40).

    Returns:
        True nếu n rất có khả năng là số nguyên tố, False nếu n chắc chắn là hợp số.
    """
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Phân tích n - 1 = 2^s * d với d lẻ
    d = n - 1
    s = 0
    while (d & 1) == 0:
        d >>= 1
        s += 1

    for _ in range(rounds):
        # Chọn ngẫu nhiên cơ số a trong [2, n - 2] bằng secrets
        a = secrets.randbelow(n - 3) + 2
        x = mod_exp(a, d, n)
        if x == 1 or x == n - 1:
            continue

        is_composite = True
        for _ in range(s - 1):
            x = mod_exp(x, 2, n)
            if x == n - 1:
                is_composite = False
                break
        if is_composite:
            return False

    return True


def generate_prime(bits: int, rounds: int = 40) -> int:
    """Sinh một số nguyên tố ngẫu nhiên có đúng `bits` bit bằng `secrets.randbits`.

    Đảm bảo bit cao nhất = 1 (đúng độ dài bit) và bit thấp nhất = 1 (số lẻ).

    Args:
        bits: Độ dài bit của số nguyên tố (>= 8).
        rounds: Số vòng kiểm tra Miller-Rabin.

    Returns:
        Số nguyên tố có đúng `bits` bit.

    Raises:
        ValueError: Nếu bits < 8.
    """
    if bits < 8:
        raise ValueError("Độ dài số nguyên tố phải từ 8 bit trở lên.")

    while True:
        candidate = secrets.randbits(bits)
        # Bật bit cao nhất (MSB) để đủ độ dài bit và bit thấp nhất (LSB) để là số lẻ
        candidate |= (1 << (bits - 1)) | 1
        if is_probable_prime(candidate, rounds=rounds):
            return candidate


def integer_nth_root(value: int, n: int) -> Tuple[int, bool]:
    """Tính căn bậc n nguyên chính xác bằng tìm kiếm nhị phân (không bị sai số dấu phẩy động).

    Args:
        value: Số nguyên không âm cần lấy căn.
        n: Bậc căn (>= 1).

    Returns:
        Tuple (root, exact) với root = floor(value^(1/n)) và exact = (root^n == value).
    """
    if value < 0:
        raise ValueError("Không hỗ trợ lấy căn bậc chẵn/nguyên của số âm.")
    if n < 1:
        raise ValueError("Bậc căn phải >= 1.")
    if value in (0, 1):
        return value, True

    low = 1
    # Ước lượng cận trên chặt: 2^(ceil(bit_length / n))
    high = 1 << ((value.bit_length() + n - 1) // n)

    while low < high:
        mid = (low + high + 1) // 2
        if mid ** n <= value:
            low = mid
        else:
            high = mid - 1

    return low, (low ** n == value)


def integer_sqrt(value: int) -> int:
    """Tính căn bậc 2 nguyên floor(sqrt(value)) chính xác cho số nguyên lớn."""
    if value < 0:
        raise ValueError("Không thể tính căn bậc hai của số âm.")
    root, _ = integer_nth_root(value, 2)
    return root


def mod_exp_trace(base: int, exponent: int, modulus: int) -> tuple[int, list[dict]]:
    """Bình phương và nhân, duyệt bit từ phải sang trái (LSB trước)."""
    if modulus <= 0:
        raise ValueError("Modulo phải là số nguyên dương.")
    if exponent < 0:
        raise ValueError("Số mũ phải không âm.")

    result = 1 % modulus
    current_base = base % modulus
    exp = exponent
    steps = []
    if exp == 0 or modulus == 1:
        steps.append({
            "step": 0, "bit": None, "exponent_before": exp,
            "base_before": current_base, "result_before": result,
            "result_after": result, "base_after": current_base,
            "exponent_after": exp, "note": "Trường hợp biên"
        })
        return result, steps

    while exp > 0:
        bit = exp & 1
        before = result
        base_before = current_base
        if bit:
            result = (result * current_base) % modulus
        current_base = (current_base * current_base) % modulus
        steps.append({
            "step": len(steps) + 1, "bit": bit, "exponent_before": exp,
            "base_before": base_before, "result_before": before,
            "result_after": result, "base_after": current_base,
            "exponent_after": exp >> 1,
            "note": "Nhân rồi bình phương" if bit else "Chỉ bình phương"
        })
        exp >>= 1

    return result, steps

def extended_gcd_trace(a: int, b: int) -> tuple[int, int, int, list[dict]]:
    """Trả (g, x, y, bảng bước) sao cho a*x + b*y = g >= 0."""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    table = [{
        "step": 0, "quotient": None, "old_r": old_r, "r": r,
        "old_s": old_s, "s": s, "old_t": old_t, "t": t,
        "note": "Khởi tạo"
    }]
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
        table.append({
            "step": len(table), "quotient": quotient, "old_r": old_r, "r": r,
            "old_s": old_s, "s": s, "old_t": old_t, "t": t,
            "note": "Cập nhật bộ ba Euclid; r = a*s + b*t"
        })
    if old_r < 0:
        old_r, old_s, old_t = -old_r, -old_s, -old_t
        table.append({
            "step": len(table), "quotient": None, "old_r": old_r, "r": 0,
            "old_s": old_s, "s": s, "old_t": old_t, "t": t,
            "note": "Chuẩn hóa dấu của GCD"
        })
    return old_r, old_s, old_t, table

def miller_rabin_trace(n: int, bases: tuple[int, ...] = (2, 3, 5)) -> tuple[bool, list[dict]]:
    """Miller-Rabin minh họa với cơ số cố định; True nghĩa là có khả năng nguyên tố.

    Không dùng kết quả cơ số cố định này thay cho is_probable_prime khi sinh khóa.
    """
    checks = []
    if n < 2:
        return False, [{"step": 0, "n": n, "passed": False, "note": "n < 2"}]
    if n in (2, 3):
        return True, [{"step": 0, "n": n, "passed": True, "note": "Số nguyên tố nhỏ"}]
    if n % 2 == 0:
        return False, [{"step": 0, "n": n, "passed": False, "note": "Số chẵn lớn hơn 2"}]
    if not bases or any(not isinstance(a, int) or isinstance(a, bool) for a in bases):
        raise ValueError("Cần cung cấp ít nhất một cơ số nguyên.")

    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    valid_bases = [a for a in bases if 2 <= a <= n - 2]
    if not valid_bases:
        raise ValueError("Không có cơ số hợp lệ trong khoảng [2, n - 2].")

    for a in valid_bases:
        x = mod_exp(a, d, n)
        values = [x]
        passed = x in (1, n - 1)
        if not passed:
            for _ in range(s - 1):
                x = mod_exp(x, 2, n)
                values.append(x)
                if x == n - 1:
                    passed = True
                    break
                if x == 1:
                    break
        checks.append({
            "step": len(checks) + 1, "n": n, "base": a, "s": s, "d": d,
            "x_values": values, "passed": passed,
            "note": "Qua vòng kiểm tra" if passed else "Phát hiện hợp số"
        })
        if not passed:
            return False, checks
    return True, checks
