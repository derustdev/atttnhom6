"""
Tệp: src/rsa_defense.py
Tác giả: Phan Van Hop - 3120224064 (TV5, @kurunetwork) - Nhóm 06 (ĐT08)
Mô tả:
    Cài đặt cơ chế phòng thủ cho RSA bằng đệm ngẫu nhiên OAEP (RFC 8017 - SHA-256 + MGF1)
    kết hợp tham số an toàn (e = 65537, khóa tối thiểu 1024 bit - khuyến nghị >= 2048 bit, modulus riêng biệt).
    - Tự động sử dụng thư viện chuẩn `cryptography` nếu có sẵn trong môi trường.
    - Đồng thời cung cấp bản cài đặt RSA-OAEP (SHA-256) chuẩn RFC 8017 bằng thư viện chuẩn
      Python (`hashlib`, `secrets`, `hmac.compare_digest`) để đối chiếu và đảm bảo chạy được
      mọi lúc không phụ thuộc gói bên ngoài.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Tuple

from src.rsa_core import (
    RSAKeyPair,
    RSAPrivateKey,
    RSAPublicKey,
    bytes_to_int,
    decrypt_int,
    encrypt_int,
    generate_keypair,
    int_to_bytes,
)

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding as crypto_padding
    from cryptography.hazmat.primitives.asymmetric import rsa as crypto_rsa

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


# Một thông báo chung cho mọi lỗi giải mã OAEP để không phân biệt được nguyên nhân.
_OAEP_DECRYPT_ERROR = "Giải mã OAEP thất bại (bản mã không hợp lệ hoặc sai khóa)."


def _mgf1_sha256(seed: bytes, mask_len: int) -> bytes:
    """Hàm sinh mặt nạ MGF1 dùng SHA-256 theo RFC 8017 mục B.2.1."""
    output = bytearray()
    counter = 0
    while len(output) < mask_len:
        c_bytes = counter.to_bytes(4, byteorder="big")
        output.extend(hashlib.sha256(seed + c_bytes).digest())
        counter += 1
    return bytes(output[:mask_len])


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def oaep_encrypt(message: bytes, public_key: RSAPublicKey, label: bytes = b"") -> bytes:
    """Mã hóa RSA-OAEP (SHA-256) theo chuẩn RFC 8017 mục 7.1.1.

    Mỗi lần mã hóa sử dụng một seed ngẫu nhiên 32 byte từ `secrets.token_bytes`,
    nhờ đó cùng một bản rõ sẽ cho ra bản mã hoàn toàn khác nhau (chống tấn công e nhỏ,
    chống phân tích xác định và phát hiện bản mã bị sửa 1 byte).
    """
    k = (public_key.n.bit_length() + 7) // 8
    h_len = hashlib.sha256().digest_size  # 32 bytes

    if not message:
        raise ValueError("Thông điệp mã hóa không được rỗng.")
    max_msg_len = k - 2 * h_len - 2
    if len(message) > max_msg_len:
        raise ValueError(
            f"Thông điệp quá dài ({len(message)} byte). Tối đa cho khóa {public_key.bit_length}-bit với OAEP-SHA256 là {max_msg_len} byte."
        )

    l_hash = hashlib.sha256(label).digest()
    ps = b"\x00" * (k - len(message) - 2 * h_len - 2)
    db = l_hash + ps + b"\x01" + message

    seed = secrets.token_bytes(h_len)
    db_mask = _mgf1_sha256(seed, k - h_len - 1)
    masked_db = _xor_bytes(db, db_mask)
    seed_mask = _mgf1_sha256(masked_db, h_len)
    masked_seed = _xor_bytes(seed, seed_mask)

    em = b"\x00" + masked_seed + masked_db
    m_int = bytes_to_int(em)
    c_int = encrypt_int(m_int, public_key)
    return int_to_bytes(c_int, length=k)


def oaep_decrypt(ciphertext: bytes, private_key: RSAPrivateKey, label: bytes = b"") -> bytes:
    """Giải mã RSA-OAEP (SHA-256) theo chuẩn RFC 8017 mục 7.1.2.

    Mọi sai lệch (dù chỉ 1 bit/1 byte trên bản mã hay sai khóa) đều trả về cùng một
    thông báo lỗi chung và vòng dò byte 0x01 luôn đi hết khối DB (không dừng sớm),
    nhằm giảm rò rỉ thông tin kiểu padding oracle (Manger).

    Giới hạn: Python không đảm bảo thời gian chạy hằng định (phép toán số nguyên lớn,
    so sánh, cắt chuỗi đều phụ thuộc dữ liệu), nên đây chỉ là biện pháp giảm thiểu,
    KHÔNG chống được hoàn toàn tấn công kênh kề thời gian. Hệ thống thực tế nên dùng
    thư viện đã kiểm định như `cryptography`.
    """
    k = (private_key.n.bit_length() + 7) // 8
    h_len = hashlib.sha256().digest_size

    if len(ciphertext) != k or k < 2 * h_len + 2:
        raise ValueError(_OAEP_DECRYPT_ERROR)

    c_int = bytes_to_int(ciphertext)
    if c_int >= private_key.n:
        raise ValueError(_OAEP_DECRYPT_ERROR)

    m_int = decrypt_int(c_int, private_key)
    em = int_to_bytes(m_int, length=k)

    y = em[0]
    masked_seed = em[1 : 1 + h_len]
    masked_db = em[1 + h_len :]

    seed_mask = _mgf1_sha256(masked_db, h_len)
    seed = _xor_bytes(masked_seed, seed_mask)
    db_mask = _mgf1_sha256(seed, k - h_len - 1)
    db = _xor_bytes(masked_db, db_mask)

    l_hash = hashlib.sha256(label).digest()
    l_hash_prime = db[:h_len]
    hash_ok = hmac.compare_digest(l_hash, l_hash_prime)

    rest = db[h_len:]
    # Duyệt hết khối, không break: ghi vị trí 0x01 đầu tiên và đánh dấu byte lạ đứng trước nó.
    found = 0
    sep_index = 0
    invalid = 0
    for idx, byte_val in enumerate(rest):
        is_one = int(byte_val == 0x01)
        is_zero = int(byte_val == 0x00)
        first_one = is_one & (1 - found)
        sep_index |= idx * first_one
        invalid |= (1 - found) & (1 - is_one) & (1 - is_zero)
        found |= is_one

    if y != 0 or not hash_ok or invalid or not found:
        raise ValueError(_OAEP_DECRYPT_ERROR)

    return rest[sep_index + 1 :]


def generate_secure_rsa_keypair(bits: int = 2048) -> RSAKeyPair:
    """Sinh cặp khóa RSA với e = 65537; từ chối khóa < 1024 bit (khuyến nghị thực tế >= 2048 bit)."""
    if bits < 1024:
        raise ValueError("Khóa RSA an toàn cần tối thiểu 1024 bit (khuyến nghị >= 2048 bit).")
    return generate_keypair(bits=bits, e=65537)


def demo_oaep_defense(plaintext: str = "ATTACK_AT_DAWN", key_bits: int = 1024) -> Tuple[bytes, bytes, str]:
    """Minh họa RSA-OAEP: cùng 1 bản rõ mã hóa 2 lần ra 2 bản mã khác nhau; giải mã ct1 để kiểm tra."""
    keypair = generate_keypair(bits=key_bits, e=65537)
    raw = plaintext.encode("utf-8")
    ct1 = oaep_encrypt(raw, keypair.public_key)
    ct2 = oaep_encrypt(raw, keypair.public_key)
    recovered = oaep_decrypt(ct1, keypair.private_key).decode("utf-8")
    return ct1, ct2, recovered


def verify_with_cryptography_library(plaintext: bytes, keypair: RSAKeyPair) -> bool:
    """Đối chiếu tương thích giữa OAEP tự cài và thư viện chuẩn `cryptography` (nếu đã cài)."""
    if not HAS_CRYPTOGRAPHY:
        return False

    pub_numbers = crypto_rsa.RSAPublicNumbers(e=keypair.public_key.e, n=keypair.public_key.n)
    pub_obj = pub_numbers.public_key()
    ct_from_lib = pub_obj.encrypt(
        plaintext,
        crypto_padding.OAEP(
            mgf=crypto_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    recovered = oaep_decrypt(ct_from_lib, keypair.private_key)
    return recovered == plaintext
