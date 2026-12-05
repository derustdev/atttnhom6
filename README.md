# Đồ án cuối kỳ An toàn thông tin (31221010) – Nhóm 06 – Đề tài 08 (ĐT08)

**Tên đề tài:** Cài đặt RSA từ đầu và các tấn công RSA "sách giáo khoa"

## 1. Môi trường thực nghiệm

- Hệ điều hành: Windows 10/11 (tương thích macOS và Linux)
- Phiên bản Python: Python 3.10+ (đã kiểm thử trên Python 3.13.9)
- Thư viện: xem `requirements.txt`
  - `matplotlib` (>= 3.8.0): vẽ biểu đồ thời gian phân tích thừa số 32–128 bit.
  - `cryptography`, `sympy` (tùy chọn): đối chiếu chuẩn OAEP và tăng tốc phân tích khóa lớn.
  - Toàn bộ phần lõi RSA, 3 tấn công, RSA-OAEP (RFC 8017) và bộ 15 test cases
    chạy được hoàn toàn bằng thư viện chuẩn Python (`secrets`, `hashlib`, `unittest`).

## 2. Cài đặt thư viện (nếu máy chưa có matplotlib)

```
pip install -r requirements.txt
```

## 3. Cách chạy chương trình (1 lệnh duy nhất)

Chạy toàn bộ 4 phần (Lõi RSA, 3 tấn công, Phòng thủ OAEP, Benchmark 32–128 bit)
và tự động sinh đầy đủ minh chứng vào thư mục `evidence/`:

```
python main.py
```

(hoặc: `python src/main.py`)

Chạy nhanh demo phần 1–3 (bỏ qua benchmark):

```
python main.py --no-benchmark
```

Mở menu tương tác (đổi tham số trực tiếp khi thuyết trình/vấn đáp):

```
python main.py --interactive
```

Chạy toàn bộ 15 trường hợp kiểm thử (TC01–TC15):

```
python -m unittest discover -s tests -v
```

## 4. Cấu trúc thư mục & đầu vào / đầu ra

| Đường dẫn | Nội dung |
|---|---|
| `src/math_utils.py` | Square-and-Multiply, Extended GCD, Miller-Rabin (dùng `secrets`). |
| `src/rsa_core.py` | Sinh khóa, mã hóa/giải mã Textbook RSA, lưu/nạp khóa JSON. |
| `src/rsa_defense.py` | Phòng thủ RSA-OAEP (SHA-256 + MGF1 theo RFC 8017). |
| `src/attacks/small_e.py` | Tấn công 1 (e = 3 trực tiếp + Håstad Broadcast CRT). |
| `src/attacks/common_modulus.py` | Tấn công 2 (dùng chung modulus n). |
| `src/attacks/factoring.py` | Tấn công 3 (Pollard's Rho Brent, Fermat, Trial Division). |
| `src/benchmark.py` | Đo thời gian phân tích thừa số 32–128 bit & vẽ biểu đồ. |
| `config/benchmark_config.json` | Cấu hình các mốc bit (32..128), số lần thử và timeout. |
| `data/demo_keys/` | Khóa thử nghiệm do `python main.py` sinh mới mỗi lần chạy ("CHỈ DÙNG ĐỂ DEMO"); không đưa lên Git. |
| `tests/test_rsa.py` | 15 ca kiểm thử (chuẩn, biên, lỗi, tấn công & phòng thủ). |
| `evidence/attack_demo_logs.txt` | Log đầy đủ kết quả chạy demo 4 phần. |
| `evidence/benchmark_results.csv` | Bảng số liệu đo thời gian phân tích thừa số 32–128 bit. |
| `evidence/factoring_time_chart.png` | Biểu đồ thời gian phân tích thừa số (tuyến tính & log). |

## 5. Cách tái hiện từng kết quả trong báo cáo

- Ví dụ tính tay (p=61, q=53, e=17, d=2753) & RSA 1024-bit: xem Phần 1 khi chạy `python main.py`.
- 3 tấn công Textbook RSA & phòng thủ OAEP: xem Phần 2 & Phần 3 trong `evidence/attack_demo_logs.txt`.
- Bảng số liệu & biểu đồ 32–128 bit: chạy `python main.py` (tự sinh CSV + PNG trong `evidence/`).
- Bảng 15 ca kiểm thử (TC01–TC15): chạy `python -m unittest discover -s tests -v`.

### Lưu ý về kết quả benchmark

Với cấu hình mặc định (`pollard_rho`, timeout 5 giây), khóa từ 32 đến 88 bit được phân tích
thành công; từ 96 bit trở lên ghi `TIMEOUT (>5.0s)` trong `evidence/benchmark_results.csv`.
Đây là kết quả đúng kỳ vọng (độ phức tạp Pollard's Rho tăng theo khoảng n^(1/4)), không phải lỗi.
Lưu ý: mỗi lần chạy sinh khóa mới nên mốc bắt đầu hết giờ có thể lệch so với CSV đã lưu.
Sau 2 mốc liên tiếp không thành công trọn vẹn (`TIMEOUT` hoặc `PARTIAL`), `src/benchmark.py`
tự ghi `TIMEOUT` cho các mốc còn lại mà không chạy, để tránh chờ vô ích; trong CSV đã lưu,
96 và 104 bit được đo thật, còn 112–128 bit là các mốc bị bỏ qua theo quy tắc này.
Muốn có số liệu cho 96–128 bit, tăng `"timeout_seconds"`, hoặc đổi `"method": "sympy"`
(cần cài `sympy`) trong `config/benchmark_config.json`.

## 6. Giới hạn đã biết

- RSA-OAEP tự cài không dừng sớm khi dò padding và trả cùng một thông báo lỗi, nhưng Python
  không đảm bảo thời gian chạy hằng định, nên chưa chống được hoàn toàn tấn công kênh kề
  thời gian. Hệ thống thực tế nên dùng thư viện đã kiểm định (`cryptography`).
- Textbook RSA mã hóa số nguyên nên các byte `0x00` ở đầu bản rõ không được giữ lại khi giải
  mã văn bản (`decrypt_text`); không ảnh hưởng tới văn bản UTF-8 thông thường.

## 7. Lưu ý đạo đức & an toàn

- Mọi khóa trong `data/demo_keys/` là khóa thử nghiệm sinh mới hoàn toàn, chỉ dùng cho mục đích học thuật.
- Không hard-code khóa bí mật trong mã nguồn; toàn bộ sinh số ngẫu nhiên dùng `secrets`.
