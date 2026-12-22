"""
Tệp: src/rsa_core.py
Tác giả: Lê Hữu Tài Chinh - 3120224019 (@derustdev) & Nguyễn Tuấn Nhật Thanh - 3120224132 (@NTNThanh0609) - Nhóm 06 (ĐT08)
Mô tả:
    Cài đặt hệ mật Textbook RSA từ đầu (sinh khóa, mã hóa, giải mã, lưu/nạp khóa JSON)
    dựa hoàn toàn trên các thuật toán tự cài trong `math_utils.py`.
    Lưu ý: Textbook RSA chỉ dùng cho mục đích học thuật và minh họa lỗ hổng;
    trong thực tế phải dùng RSA-OAEP (xem `src/rsa_defense.py`).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional

from src.math_utils import gcd, generate_prime, mod_exp, mod_inverse


@dataclass(frozen=True)
class RSAPublicKey:
    """Khóa công khai RSA gồm (n, e)."""
    n: int
    e: int

    @property
    def bit_length(self) -> int:
        return self.n.bit_length()


@dataclass(frozen=True)
class RSAPrivateKey:
    """Khóa bí mật RSA gồm (n, d) kèm (p, q) phục vụ phân tích học thuật."""
    n: int
    d: int
    p: int
    q: int

    @property
    def bit_length(self) -> int:
        return self.n.bit_length()


@dataclass(frozen=True)
class RSAKeyPair:
    """Cặp khóa RSA (công khai và bí mật)."""
    public_key: RSAPublicKey
    private_key: RSAPrivateKey


def generate_keypair(
    bits: int = 1024,
    e: int = 65537,
    min_pq_diff_bits: Optional[int] = None,
) -> RSAKeyPair:
    """Sinh cặp khóa RSA có modulus n dài đúng `bits` bit.

    Args:
        bits: Độ dài bit của modulus n (>= 16).
        e: Số mũ công khai (mặc định 65537; có thể đặt e = 3 để minh họa tấn công).
        min_pq_diff_bits: Khoảng cách tối thiểu giữa p và q theo số bit (chống Fermat).

    Returns:
        Đối tượng RSAKeyPair hợp lệ.

    Raises:
        ValueError: Nếu tham số bits hoặc e không hợp lệ.
    """
    if bits < 16:
        raise ValueError("Độ dài khóa RSA phải từ 16 bit trở lên.")
    if e < 3 or e % 2 == 0:
        raise ValueError("Số mũ công khai e phải là số nguyên lẻ >= 3.")

    p_bits = bits // 2
    q_bits = bits - p_bits

    # Khoảng cách tối thiểu giữa p và q để tránh p quá gần q (khi bits đủ lớn)
    if min_pq_diff_bits is None:
        min_pq_diff_bits = max(0, p_bits - 16) if bits >= 64 else 0

    for _ in range(10000):
        p = generate_prime(p_bits)
        q = generate_prime(q_bits)
        if p == q:
            continue
        if min_pq_diff_bits > 0 and abs(p - q) < (1 << min_pq_diff_bits):
            continue

        n = p * q
        if n.bit_length() != bits:
            continue

        phi = (p - 1) * (q - 1)
        if gcd(e, phi) != 1:
            continue

        d = mod_inverse(e, phi)
        return RSAKeyPair(
            public_key=RSAPublicKey(n=n, e=e),
            private_key=RSAPrivateKey(n=n, d=d, p=p, q=q),
        )

    raise RuntimeError("Không thể sinh cặp khóa RSA phù hợp sau nhiều lần thử.")


def encrypt_int(message_int: int, public_key: RSAPublicKey) -> int:
    """Mã hóa số nguyên m thành bản mã c = m^e mod n (Textbook RSA)."""
    if not isinstance(message_int, int):
        raise TypeError("Thông điệp dạng số phải là kiểu int.")
    if message_int < 0 or message_int >= public_key.n:
        raise ValueError("Thông điệp dạng số phải nằm trong khoảng [0, n - 1].")
    return mod_exp(message_int, public_key.e, public_key.n)


def decrypt_int(ciphertext_int: int, private_key: RSAPrivateKey) -> int:
    """Giải mã bản mã số nguyên c thành m = c^d mod n (Textbook RSA)."""
    if not isinstance(ciphertext_int, int):
        raise TypeError("Bản mã dạng số phải là kiểu int.")
    if ciphertext_int < 0 or ciphertext_int >= private_key.n:
        raise ValueError("Bản mã không hợp lệ (phải nằm trong khoảng [0, n - 1]).")
    return mod_exp(ciphertext_int, private_key.d, private_key.n)


def bytes_to_int(data: bytes) -> int:
    """Chuyển chuỗi byte sang số nguyên lớn theo chuẩn big-endian."""
    return int.from_bytes(data, byteorder="big")


def int_to_bytes(value: int, length: Optional[int] = None) -> bytes:
    """Chuyển số nguyên không âm sang chuỗi byte theo chuẩn big-endian."""
    if value < 0:
        raise ValueError("Không thể chuyển số nguyên âm sang bytes.")
    if value == 0:
        return b"\x00" * (length if length is not None else 1)
    min_len = (value.bit_length() + 7) // 8
    out_len = max(min_len, length) if length is not None else min_len
    return value.to_bytes(out_len, byteorder="big")


def encrypt_text(plaintext: str, public_key: RSAPublicKey) -> int:
    """Mã hóa chuỗi UTF-8 bằng Textbook RSA (chỉ hỗ trợ thông điệp ngắn hơn modulus n)."""
    if not plaintext:
        raise ValueError("Thông điệp không được rỗng.")
    raw = plaintext.encode("utf-8")
    m = bytes_to_int(raw)
    if m >= public_key.n:
        raise ValueError(
            f"Thông điệp quá dài ({len(raw)} byte) so với kích thước khóa ({public_key.bit_length} bit)."
        )
    return encrypt_int(m, public_key)


def decrypt_text(ciphertext_int: int, private_key: RSAPrivateKey) -> str:
    """Giải mã bản mã Textbook RSA về chuỗi UTF-8."""
    m = decrypt_int(ciphertext_int, private_key)
    raw = int_to_bytes(m)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Giải mã thất bại: sai khóa hoặc bản mã đã bị thay đổi.") from exc


def save_demo_keypair(keypair: RSAKeyPair, filepath: Path, label: str = "demo_key") -> None:
    """Lưu cặp khóa thử nghiệm ra tệp JSON trong `data/demo_keys/`.

    Không bao giờ hard-code khóa trong mã nguồn; luôn ghi chú rõ khóa chỉ dùng để demo.
    """
    filepath.parent.mkdir(parents=True, exist_ok=True)
    payload: Dict[str, object] = {
        "notice": "CHỈ DÙNG ĐỂ DEMO - KHÔNG SỬ DỤNG TRONG THỰC TẾ",
        "label": label,
        "bits": keypair.public_key.bit_length,
        "public_key": {
            "n": str(keypair.public_key.n),
            "e": keypair.public_key.e,
        },
        "private_key": {
            "n": str(keypair.private_key.n),
            "d": str(keypair.private_key.d),
            "p": str(keypair.private_key.p),
            "q": str(keypair.private_key.q),
        },
    }
    filepath.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def load_demo_keypair(filepath: Path) -> RSAKeyPair:
    """Đọc cặp khóa thử nghiệm từ tệp JSON trong `data/demo_keys/`."""
    if not filepath.exists():
        raise FileNotFoundError(f"Không tìm thấy tệp khóa demo: {filepath}")
    data = json.loads(filepath.read_text(encoding="utf-8"))
    pub = RSAPublicKey(
        n=int(data["public_key"]["n"]),
        e=int(data["public_key"]["e"]),
    )
    priv = RSAPrivateKey(
        n=int(data["private_key"]["n"]),
        d=int(data["private_key"]["d"]),
        p=int(data["private_key"]["p"]),
        q=int(data["private_key"]["q"]),
    )
    return RSAKeyPair(public_key=pub, private_key=priv)


def validate_rsa_params(bits: int, e: int) -> list[str]:
    """Trả danh sách cảnh báo; ValueError cho tham số không hợp lệ.

    Không chặn các tham số yếu nhưng hợp lệ, để nhóm vẫn mô phỏng tấn công.
    Một danh sách rỗng không bảo đảm RSA an toàn trong thực tế.
    """
    if not isinstance(bits, int) or isinstance(bits, bool) or bits < 16:
        raise ValueError("Độ dài khóa RSA phải là số nguyên từ 16 bit trở lên.")
    if not isinstance(e, int) or isinstance(e, bool) or e < 3 or e % 2 == 0:
        raise ValueError("Số mũ công khai e phải là số nguyên lẻ >= 3.")

    warnings = []
    if bits < 1024:
        warnings.append("Khóa RSA dưới 1024 bit: yếu, chỉ dùng minh họa học thuật.")
    if e == 3:
        warnings.append("e=3: Textbook RSA có thể gặp tấn công số mũ công khai nhỏ.")
    return warnings
