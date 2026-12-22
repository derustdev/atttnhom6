"""
Tệp: src/main.py
Tác giả: Lê Hữu Tài Chinh - 3120224019 (@derustdev) - TV1, Nhóm 06 (ĐT08)
Mô tả:
    Điểm chạy chính của Đề tài 8 (ĐT08): Cài đặt RSA từ đầu và các tấn công RSA "sách giáo khoa".
    - Mặc định (`python main.py` hoặc `python src/main.py`): chạy đầy đủ 4 phần
      (Lõi RSA, 3 Tấn công, Phòng thủ RSA-OAEP, Benchmark 32–128 bit) và xuất minh chứng vào `evidence/`.
    - Chế độ tương tác (`python main.py --interactive`): cho phép đổi tham số trực tiếp khi thuyết trình/vấn đáp.
"""

from __future__ import annotations

import argparse
import io
import sys
from contextlib import redirect_stdout
from pathlib import Path

# Đảm bảo import `src.*` hoạt động dù chạy từ gốc dự án hay từ bên trong thư mục `src/`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.attacks.common_modulus import attack_common_modulus
from src.attacks.factoring import factor_modulus, recover_private_key_from_factors
from src.attacks.small_e import attack_hastad_broadcast, attack_small_e_direct
from src.benchmark import load_benchmark_config, run_factoring_benchmark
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
from src.rsa_defense import HAS_CRYPTOGRAPHY, oaep_decrypt, oaep_encrypt, verify_with_cryptography_library

DEMO_KEYS_DIR = PROJECT_ROOT / "data" / "demo_keys"
EVIDENCE_DIR = PROJECT_ROOT / "evidence"
CONFIG_PATH = PROJECT_ROOT / "config" / "benchmark_config.json"


def demo_core_rsa() -> None:
    """Phần 1: Minh họa ví dụ tính tay nhỏ và cài đặt RSA từ đầu."""
    print("=" * 78)
    print("PHẦN 1: CÀI ĐẶT RSA TỪ ĐẦU (MILLER-RABIN, EUCLID MỞ RỘNG, BÌNH PHƯƠNG & NHÂN)")
    print("=" * 78)

    # 1.1 Ví dụ tính tay với tham số nhỏ (khớp phần Cơ sở lý thuyết trong báo cáo)
    p, q, e = 61, 53, 17
    n = p * q
    phi = (p - 1) * (q - 1)
    d = mod_inverse(e, phi)
    m_small = 65
    c_small = mod_exp(m_small, e, n)
    m_dec = mod_exp(c_small, d, n)
    print("[1.1] Ví dụ tính tay tham số nhỏ:")
    print(f"      p = {p}, q = {q} => n = {n}, phi(n) = {phi}")
    print(f"      e = {e} => d = e^(-1) mod phi(n) = {d}")
    print(f"      m = {m_small} -> c = m^e mod n = {c_small} -> giải mã c^d mod n = {m_dec} (Khớp: {m_dec == m_small})")

    # 1.2 Sinh khóa RSA 1024-bit từ đầu bằng secrets & lưu vào data/demo_keys/
    key_file = DEMO_KEYS_DIR / "rsa_1024_demo.json"
    keypair = generate_keypair(bits=1024, e=65537)
    save_demo_keypair(keypair, key_file, label="rsa_1024_textbook_demo")
    loaded = load_demo_keypair(key_file)

    msg = "Xin chao ATTT - Nhom 06 - DT08!"
    ct = encrypt_text(msg, loaded.public_key)
    pt = decrypt_text(ct, loaded.private_key)
    print("\n[1.2] Sinh khóa 1024-bit (dùng secrets + Miller-Rabin) & mã hóa/giải mã:")
    print(f"      Đã lưu khóa demo tại: {key_file.relative_to(PROJECT_ROOT)}")
    print(f"      Độ dài modulus n : {loaded.public_key.bit_length} bit, e = {loaded.public_key.e}")
    print(f"      Bản rõ gốc       : {msg}")
    print(f"      Bản mã (hex rút gọn): {hex(ct)[:42]}...")
    print(f"      Giải mã thu được : {pt} (Khớp: {pt == msg})")


def demo_three_attacks() -> None:
    """Phần 2: Tái hiện 3 tấn công trên Textbook RSA."""
    print("\n" + "=" * 78)
    print("PHẦN 2: TÁI HIỆN 3 TẤN CÔNG TRÊN TEXTBOOK RSA")
    print("=" * 78)

    # --- Tấn công 1A: Mũ công khai nhỏ e = 3 (m^3 < n) ---
    print("\n[2.1A] Tấn công 1A - Mũ công khai nhỏ e = 3 (trường hợp trực tiếp m^3 < n):")
    kp_e3 = generate_keypair(bits=1024, e=3)
    save_demo_keypair(kp_e3, DEMO_KEYS_DIR / "rsa_1024_e3_demo.json", label="attack_small_e3")
    short_msg = "SECRET_E3"
    ct_e3 = encrypt_text(short_msg, kp_e3.public_key)
    res_1a = attack_small_e_direct(ct_e3, e=3)
    print(f"      Bản rõ gốc      : {short_msg} (bit_length(m^3) = {(bytes_to_int(short_msg.encode()) ** 3).bit_length()} < 1024)")
    print(f"      Tấn công thành công: {res_1a.success}")
    print(f"      Bản rõ khôi phục: {res_1a.recovered_text}")
    print(f"      Ghi chú         : {res_1a.detail}")

    # --- Tấn công 1B: Håstad's Broadcast Attack (e = 3, 3 người nhận) ---
    print("\n[2.1B] Tấn công 1B - Håstad's Broadcast Attack (cùng bản rõ gửi cho 3 người dùng e = 3):")
    receivers = [generate_keypair(bits=512, e=3) for _ in range(3)]
    broadcast_msg = "Thong diep Broadcast (m^3 > n) bi pha bang CRT!"
    cts = [encrypt_text(broadcast_msg, r.public_key) for r in receivers]
    res_1b = attack_hastad_broadcast(cts, [r.public_key for r in receivers], e=3)
    print(f"      Bản rõ gốc      : {broadcast_msg}")
    print(f"      Tấn công thành công: {res_1b.success}")
    print(f"      Bản rõ khôi phục: {res_1b.recovered_text}")
    print(f"      Ghi chú         : {res_1b.detail}")

    # --- Tấn công 2: Dùng chung modulus n ---
    print("\n[2.2] Tấn công 2 - Dùng chung modulus n (Common Modulus Attack):")
    kp_common = generate_keypair(bits=1024, e=17)
    n_shared = kp_common.public_key.n
    e1, e2 = 17, 65537
    # Đảm bảo gcd(e2, phi) == 1 (trong thực tế hiếm khi sai với 65537, kiểm tra để chắc chắn)
    phi_shared = (kp_common.private_key.p - 1) * (kp_common.private_key.q - 1)
    while extended_gcd(e2, phi_shared)[0] != 1 or extended_gcd(e1, e2)[0] != 1:
        e2 += 2
    pub1 = RSAPublicKey(n=n_shared, e=e1)
    pub2 = RSAPublicKey(n=n_shared, e=e2)
    common_msg = "COMMON_MODULUS_LEAKED!"
    c1 = encrypt_text(common_msg, pub1)
    c2 = encrypt_text(common_msg, pub2)
    res_2 = attack_common_modulus(n_shared, e1, e2, c1, c2)
    print(f"      Dùng chung n (1024-bit) với e1 = {e1}, e2 = {e2}")
    print(f"      Bản rõ gốc      : {common_msg}")
    print(f"      Tấn công thành công: {res_2.success} (s1 = {res_2.s1}, s2 = {res_2.s2})")
    print(f"      Bản rõ khôi phục: {res_2.recovered_text}")

    # --- Tấn công 3: Phân tích thừa số khóa ngắn ---
    print("\n[2.3] Tấn công 3 - Phân tích thừa số khóa ngắn (Pollard's Rho Brent, khóa 56-bit):")
    kp_short = generate_keypair(bits=56, e=65537)
    save_demo_keypair(kp_short, DEMO_KEYS_DIR / "rsa_56_short_demo.json", label="attack_short_key_56bit")
    secret_num = 123456789012
    c_short = encrypt_int(secret_num, kp_short.public_key)
    fac_res = factor_modulus(kp_short.public_key.n, method="pollard_rho", timeout_seconds=10.0)
    print(f"      Modulus n (56-bit) = {kp_short.public_key.n}")
    print(f"      Phân tích thành công: {fac_res.success} trong {fac_res.elapsed_seconds:.5f} giây")
    if fac_res.success and fac_res.p and fac_res.q:
        recovered_priv = recover_private_key_from_factors(kp_short.public_key, fac_res.p, fac_res.q)
        recovered_num = decrypt_int(c_short, recovered_priv)
        print(f"      Tìm được p = {fac_res.p}, q = {fac_res.q}")
        print(f"      Khôi phục khóa bí mật d và giải mã: {recovered_num} (Khớp bản rõ {secret_num}: {recovered_num == secret_num})")


def demo_defense_oaep() -> None:
    """Phần 3: Minh họa phòng thủ bằng RSA-OAEP (trước vs sau phòng thủ)."""
    print("\n" + "=" * 78)
    print("PHẦN 3: PHÒNG THỦ BẰNG RSA-OAEP (SHA-256) & THAM SỐ AN TOÀN")
    print("=" * 78)

    kp_safe = generate_keypair(bits=1024, e=65537)
    msg = b"SECRET_E3"

    ct1 = oaep_encrypt(msg, kp_safe.public_key)
    ct2 = oaep_encrypt(msg, kp_safe.public_key)
    dec1 = oaep_decrypt(ct1, kp_safe.private_key)

    print("[3.1] Tính ngẫu nhiên hóa (IND-CPA) của RSA-OAEP:")
    print(f"      Cùng 1 bản rõ mã hóa 2 lần ra 2 bản mã khác nhau: {ct1 != ct2}")
    print(f"      Giải mã bản mã 1 khớp bản rõ gốc: {dec1 == msg}")

    # Thử tấn công căn bậc 3 ngay cả khi e = 3 nhưng có đệm OAEP
    kp_e3_oaep = generate_keypair(bits=1024, e=3)
    ct_e3_oaep = oaep_encrypt(msg, kp_e3_oaep.public_key)
    res_blocked = attack_small_e_direct(bytes_to_int(ct_e3_oaep), e=3)
    print("\n[3.2] Thử lại tấn công e = 3 sau khi bật đệm OAEP:")
    print(f"      Tấn công trực tiếp thành công: {res_blocked.success} -> ĐÃ BỊ CHẶN!")
    print(f"      Lý do: {res_blocked.detail}")

    # Thử sửa 1 byte bản mã OAEP
    tampered = bytearray(ct1)
    tampered[-1] ^= 0x01
    try:
        oaep_decrypt(bytes(tampered), kp_safe.private_key)
        tamper_detected = False
    except ValueError as exc:
        tamper_detected = True
        tamper_msg = str(exc)
    print("\n[3.3] Kiểm tra toàn vẹn khi kẻ tấn công sửa 1 byte bản mã OAEP:")
    print(f"      Phát hiện và từ chối bản mã bị sửa: {tamper_detected} ({tamper_msg})")

    if HAS_CRYPTOGRAPHY:
        matched = verify_with_cryptography_library(msg, kp_safe)
        print(f"\n[3.4] Đối chiếu tương thích chéo với thư viện chuẩn `cryptography`: {matched}")
    else:
        print("\n[3.4] Lưu ý: Thư viện tùy chọn `cryptography` chưa cài; đang chạy chuẩn RFC 8017 thuần Python.")


def run_all_demos(skip_benchmark: bool = False) -> None:
    """Chạy toàn bộ 4 phần và ghi log minh chứng vào `evidence/attack_demo_logs.txt`."""
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    log_buffer = io.StringIO()

    class _TeeIO:
        def __init__(self, *streams):
            self.streams = streams

        def write(self, data: str) -> int:
            for s in self.streams:
                s.write(data)
            return len(data)

        def flush(self) -> None:
            for s in self.streams:
                s.flush()

    tee = _TeeIO(sys.stdout, log_buffer)
    with redirect_stdout(tee):
        demo_core_rsa()
        demo_three_attacks()
        demo_defense_oaep()

        if not skip_benchmark:
            print("\n" + "=" * 78)
            print("PHẦN 4: ĐO THỜI GIAN PHÂN TÍCH THỪA SỐ THEO ĐỘ DÀI KHÓA (32–128 BIT)")
            print("=" * 78)
            cfg = load_benchmark_config(CONFIG_PATH)
            csv_out = EVIDENCE_DIR / "benchmark_results.csv"
            chart_out = EVIDENCE_DIR / "factoring_time_chart.png"
            run_factoring_benchmark(
                bit_lengths=cfg["bit_lengths"],
                trials_per_bit=cfg["trials_per_bit"],
                timeout_seconds=cfg["timeout_seconds"],
                method=cfg["method"],
                csv_path=csv_out,
                chart_path=chart_out,
                verbose=True,
            )
            print(f"\nĐã lưu bảng số liệu : {csv_out.relative_to(PROJECT_ROOT)}")
            print(f"Đã lưu biểu đồ      : {chart_out.relative_to(PROJECT_ROOT)}")

    log_file = EVIDENCE_DIR / "attack_demo_logs.txt"
    log_file.write_text(log_buffer.getvalue(), encoding="utf-8")
    print(f"Đã lưu log minh chứng: {log_file.relative_to(PROJECT_ROOT)}")


def interactive_menu() -> None:
    """Chế độ tương tác an toàn (nhập sai không crash), thuận tiện đổi tham số khi vấn đáp."""
    while True:
        print("\n" + "-" * 60)
        print("MENU TƯƠNG TÁC ĐT08 - RSA & CÁC TẤN CÔNG TEXTBOOK RSA")
        print("-" * 60)
        print("1. Chạy toàn bộ demo + benchmark 32–128 bit (xuất evidence/)")
        print("2. Sinh khóa RSA tùy chỉnh & mã hóa/giải mã chuỗi")
        print("3. Thử tấn công mũ e = 3 nhỏ với chuỗi tự nhập")
        print("4. Thử phân tích thừa số khóa RSA tùy chọn số bit (32–72 bit)")
        print("5. Thử tính tay nhanh (mod_exp / mod_inverse / Miller-Rabin)")
        print("0. Thoát")

        choice = input("Chọn chức năng (0-5): ").strip()
        try:
            if choice == "0":
                print("Đã thoát chương trình.")
                break
            elif choice == "1":
                run_all_demos(skip_benchmark=False)
            elif choice == "2":
                bits = int(input("Nhập độ dài khóa (bit, ví dụ 512 hoặc 1024): ").strip())
                e_val = int(input("Nhập mũ công khai e (mặc định 65537): ").strip() or "65537")
                msg = input("Nhập thông điệp cần mã hóa: ")
                kp = generate_keypair(bits=bits, e=e_val)
                ct = encrypt_text(msg, kp.public_key)
                pt = decrypt_text(ct, kp.private_key)
                print(f"-> Bản mã (hex rút gọn): {hex(ct)[:48]}...")
                print(f"-> Giải mã thu được    : {pt}")
            elif choice == "3":
                msg = input("Nhập thông điệp ngắn (ví dụ HI_RSA): ")
                kp = generate_keypair(bits=1024, e=3)
                ct = encrypt_text(msg, kp.public_key)
                res = attack_small_e_direct(ct, e=3)
                print(f"-> Tấn công thành công: {res.success} | Khôi phục: {res.recovered_text}")
                print(f"-> Chi tiết: {res.detail}")
            elif choice == "4":
                bits = int(input("Nhập độ dài khóa cần phá (32–72 bit): ").strip())
                kp = generate_keypair(bits=bits, e=65537)
                res = factor_modulus(kp.public_key.n, method="pollard_rho", timeout_seconds=10.0)
                print(f"-> Thành công: {res.success} | Thời gian: {res.elapsed_seconds:.5f}s | p={res.p}, q={res.q}")
            elif choice == "5":
                a = int(input("Nhập cơ số a: ").strip())
                b = int(input("Nhập số mũ b: ").strip())
                n = int(input("Nhập modulo n: ").strip())
                print(f"-> {a}^{b} mod {n} = {mod_exp(a, b, n)}")
                print(f"-> is_probable_prime({n}) = {is_probable_prime(n)}")
            else:
                print("Lựa chọn không hợp lệ, vui lòng nhập số từ 0 đến 5.")
        except (ValueError, TypeError) as exc:
            print(f"[Lỗi đầu vào] {exc}")
        except KeyboardInterrupt:
            print("\nĐã hủy thao tác hiện tại.")


def main() -> None:
    parser = argparse.ArgumentParser(description="ĐT08 - Cài đặt RSA từ đầu và các tấn công Textbook RSA")
    parser.add_argument("--interactive", "-i", action="store_true", help="Mở menu tương tác đổi tham số")
    parser.add_argument("--no-benchmark", action="store_true", help="Chạy demo 1–3, bỏ qua benchmark 32–128 bit")
    args = parser.parse_args()

    if args.interactive:
        interactive_menu()
    else:
        run_all_demos(skip_benchmark=args.no_benchmark)


if __name__ == "__main__":
    main()
