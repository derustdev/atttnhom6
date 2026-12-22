"""
Tệp: src/attacks/factoring.py
Tác giả: Lê Văn Mạnh - 3120224094 (@let351862-max) - TV4, Nhóm 06 (ĐT08)
MSSV: 3120224094
Lớp: 24CNTT1
Mô tả:
    Tấn công 3 trên Textbook RSA: Phân tích thừa số khóa ngắn (Factoring Attack).
    Cài đặt từ đầu các thuật toán:
    1. Trial Division (chia thử — chỉ hiệu quả với khóa rất nhỏ).
    2. Fermat's Factorization (phá nhanh khi p và q nằm gần nhau).
    3. Pollard's Rho phiên bản Brent (độ phức tạp kỳ vọng O(n^(1/4)), phân tích tốt khóa 32–72 bit).
    Hỗ trợ thêm engine `sympy.factorint` (nếu đã cài) để đối chiếu với khóa lớn hơn (80–128 bit).
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Optional, Tuple

from src.math_utils import gcd, integer_sqrt, is_probable_prime, mod_inverse
from src.rsa_core import RSAPrivateKey, RSAPublicKey

try:
    from sympy.ntheory import factorint as sympy_factorint

    HAS_SYMPY = True
except ImportError:
    HAS_SYMPY = False


@dataclass
class FactoringResult:
    """Kết quả phân tích thừa số modulus n = p * q."""
    success: bool
    n: int
    p: Optional[int]
    q: Optional[int]
    elapsed_seconds: float
    algorithm: str
    timed_out: bool = False
    detail: str = ""


def trial_division_factor(n: int, timeout_seconds: float = 5.0) -> Optional[Tuple[int, int]]:
    """Phân tích thừa số bằng phép chia thử cơ bản (có giới hạn thời gian)."""
    start = time.perf_counter()
    if n % 2 == 0:
        return 2, n // 2
    if n % 3 == 0:
        return 3, n // 3

    limit = integer_sqrt(n)
    i = 5
    steps = 0
    while i <= limit:
        if n % i == 0:
            return i, n // i
        if n % (i + 2) == 0:
            return i + 2, n // (i + 2)
        i += 6
        steps += 1
        if steps % 5000 == 0 and (time.perf_counter() - start) > timeout_seconds:
            return None
    return None


def fermat_factor(n: int, max_iterations: int = 200_000, timeout_seconds: float = 5.0) -> Optional[Tuple[int, int]]:
    """Thuật toán phân tích thừa số Fermat: cực nhanh khi |p - q| nhỏ."""
    start = time.perf_counter()
    if n % 2 == 0:
        return 2, n // 2

    a = integer_sqrt(n)
    if a * a < n:
        a += 1

    for step in range(max_iterations):
        b2 = a * a - n
        b = integer_sqrt(b2)
        if b * b == b2:
            p = a - b
            q = a + b
            if p > 1 and q > 1 and p * q == n:
                return min(p, q), max(p, q)
        a += 1
        if step % 2000 == 0 and (time.perf_counter() - start) > timeout_seconds:
            return None
    return None


def pollards_rho_brent(n: int, timeout_seconds: float = 10.0) -> Optional[int]:
    """Tìm một ước không tầm thường của hợp số lẻ n bằng thuật toán Pollard's Rho (Brent)."""
    if n % 2 == 0:
        return 2
    if n % 3 == 0:
        return 3
    if is_probable_prime(n):
        return n

    start = time.perf_counter()

    while (time.perf_counter() - start) < timeout_seconds:
        # Chọn tham số khởi tạo ngẫu nhiên bằng secrets
        y = secrets.randbelow(n - 1) + 1
        c = secrets.randbelow(n - 1) + 1
        m = 128

        g = 1
        r = 1
        q_acc = 1
        x = y
        ys = y

        while g == 1:
            x = y
            for _ in range(r):
                y = (y * y + c) % n

            k = 0
            while k < r and g == 1:
                ys = y
                step_limit = min(m, r - k)
                for _ in range(step_limit):
                    y = (y * y + c) % n
                    q_acc = (q_acc * abs(x - y)) % n
                g = gcd(q_acc, n)
                k += m
                if (time.perf_counter() - start) >= timeout_seconds:
                    return None
            r <<= 1

        if g == n:
            while True:
                ys = (ys * ys + c) % n
                g = gcd(abs(x - ys), n)
                if g > 1:
                    break
                if (time.perf_counter() - start) >= timeout_seconds:
                    return None

        if 1 < g < n:
            return g

    return None


def factor_modulus(
    n: int,
    method: str = "pollard_rho",
    timeout_seconds: float = 10.0,
) -> FactoringResult:
    """Phân tích thừa số modulus RSA n = p * q bằng thuật toán được chọn.

    Args:
        n: Modulus RSA cần phân tích.
        method: Một trong {"pollard_rho", "fermat", "trial_division", "sympy"}.
        timeout_seconds: Giới hạn thời gian chạy (giây).
    """
    start = time.perf_counter()

    if method == "trial_division":
        pair = trial_division_factor(n, timeout_seconds=timeout_seconds)
        elapsed = time.perf_counter() - start
        if pair is None:
            return FactoringResult(False, n, None, None, elapsed, method, timed_out=True, detail="Vượt quá thời gian giới hạn.")
        return FactoringResult(True, n, pair[0], pair[1], elapsed, method, detail="Phân tích thành công bằng chia thử.")

    if method == "fermat":
        pair = fermat_factor(n, timeout_seconds=timeout_seconds)
        elapsed = time.perf_counter() - start
        if pair is None:
            return FactoringResult(False, n, None, None, elapsed, method, timed_out=True, detail="Không tìm được thừa số (p, q không gần nhau hoặc quá thời gian).")
        return FactoringResult(True, n, pair[0], pair[1], elapsed, method, detail="Phân tích thành công bằng Fermat.")

    if method == "sympy":
        if not HAS_SYMPY:
            elapsed = time.perf_counter() - start
            return FactoringResult(False, n, None, None, elapsed, method, detail="Chưa cài đặt thư viện sympy.")
        factors = sympy_factorint(n)
        elapsed = time.perf_counter() - start
        primes = []
        for prime_val, exp in factors.items():
            primes.extend([prime_val] * exp)
        if len(primes) >= 2:
            p = primes[0]
            q = n // p
            return FactoringResult(True, n, min(p, q), max(p, q), elapsed, method, detail="Phân tích thành công bằng sympy.factorint.")
        return FactoringResult(False, n, None, None, elapsed, method, detail="Không phân tích được thành 2 thừa số.")

    # Mặc định: Pollard's Rho (Brent)
    factor = pollards_rho_brent(n, timeout_seconds=timeout_seconds)
    elapsed = time.perf_counter() - start
    if factor is None or factor in (1, n):
        return FactoringResult(
            success=False,
            n=n,
            p=None,
            q=None,
            elapsed_seconds=elapsed,
            algorithm="pollard_rho",
            timed_out=True,
            detail=f"Vượt quá giới hạn thời gian ({timeout_seconds:.1f}s) cho khóa {n.bit_length()} bit.",
        )

    other = n // factor
    p, q = min(factor, other), max(factor, other)
    return FactoringResult(
        success=True,
        n=n,
        p=p,
        q=q,
        elapsed_seconds=elapsed,
        algorithm="pollard_rho",
        detail=f"Phân tích thành công khóa {n.bit_length()} bit bằng Pollard's Rho (Brent).",
    )


def recover_private_key_from_factors(public_key: RSAPublicKey, p: int, q: int) -> RSAPrivateKey:
    """Từ hai thừa số p, q đã phân tích được, tính lại khóa bí mật d = e^(-1) mod phi(n)."""
    if p * q != public_key.n:
        raise ValueError("Tích p * q không khớp với modulus n.")
    phi = (p - 1) * (q - 1)
    d = mod_inverse(public_key.e, phi)
    return RSAPrivateKey(n=public_key.n, d=d, p=p, q=q)


def pollards_p_minus_1(n: int, bound: int = 10000) -> Optional[int]:
    """TV4: Pollard p-1 cơ bản cho số nhỏ trong bài tập. Trả một ước hoặc None."""
    if not 4 <= n < 2**128 or not 2 <= bound <= 10000:
        raise ValueError("Yêu cầu 4 <= n < 2^128, B từ 2 đến 10000.")
    if n % 2 == 0:
        return 2
    a = 2
    for k in range(2, bound + 1):
        a = pow(a, k, n)
        d = gcd(a - 1, n)
        if d > 1:
            return d if d < n else None
    return None


def demo_fermat_close_primes(bits: int = 64) -> dict:
    """TV4: chỉ đo Fermat trên cặp nguyên tố mẫu tự sinh."""
    from src.math_utils import generate_prime
    if bits % 2 or not 16 <= bits <= 64:
        raise ValueError("Chọn số bit chẵn từ 16 đến 64.")
    while True:
        p = generate_prime(bits // 2)
        q = p + 2
        while not is_probable_prime(q):
            q += 2
        n = p * q
        if n.bit_length() == bits and q.bit_length() == bits // 2:
            break
    start = time.perf_counter()
    pair = fermat_factor(n)
    elapsed = time.perf_counter() - start
    return dict(bits=bits, p=p, q=q, n=n, success=pair == (p, q),
                elapsed_seconds=elapsed, under_10ms=elapsed < 0.01)
