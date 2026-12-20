================================================================================
ĐỒ ÁN CUỐI KỲ AN TOÀN THÔNG TIN (31221010) - NHÓM 06 - ĐỀ TÀI 08 (ĐT08)
Tên đề tài: Cài đặt RSA từ đầu và các tấn công RSA "sách giáo khoa"
================================================================================

1. MÔI TRƯỜNG THỰC NGHIỆM
- Hệ điều hành: Windows 10/11 (tương thích macOS và Linux)
- Phiên bản Python: Python 3.10+ (đã kiểm thử trên Python 3.13.9)
- Thư viện: xem `requirements.txt`
  + `matplotlib` (>= 3.8.0): vẽ biểu đồ thời gian phân tích thừa số 32–128 bit.
  + `cryptography`, `sympy` (tùy chọn): đối chiếu chuẩn OAEP và tăng tốc phân tích khóa lớn.
  + Toàn bộ phần lõi RSA, 3 tấn công, RSA-OAEP (RFC 8017) và bộ 27 test cases
    chạy được hoàn toàn bằng thư viện chuẩn Python (`secrets`, `hashlib`, `unittest`).

2. CÀI ĐẶT THƯ VIỆN (nếu máy chưa có matplotlib)
    pip install -r requirements.txt

3. CÁCH CHẠY CHƯƠNG TRÌNH (1 LỆNH DUY NHẤT)
- Chạy toàn bộ 4 phần (Lõi RSA, 3 tấn công, Phòng thủ OAEP, Benchmark 32–128 bit)
  và tự động sinh đầy đủ minh chứng vào thư mục `evidence/`:
    python main.py
  (hoặc: `python src/main.py`)

- Chạy nhanh demo phần 1–3 (bỏ qua benchmark):
    python main.py --no-benchmark

- Mở menu tương tác (đổi tham số trực tiếp khi thuyết trình/vấn đáp):
    python main.py --interactive

- Mở giao diện Web Demo trực quan (Editorial 5 chương, 0 thư viện ngoài):
    python server.py
  Sau đó mở trình duyệt tại: http://127.0.0.1:8000

- Chạy toàn bộ 27 trường hợp kiểm thử (`TC01–TC20` trong `test_rsa.py` + 7 test `test_tv4.py`):
    python -m unittest discover -s tests -v

4. CẤU TRÚC THƯ MỤC & ĐẦU VÀO / ĐẦU RA
- `src/math_utils.py`            : Square-and-Multiply, Extended GCD, Miller-Rabin & các hàm `*_trace` (dùng `secrets`).
- `src/rsa_core.py`              : Sinh khóa, kiểm tra tham số `validate_rsa_params`, mã hóa/giải mã Textbook RSA, JSON khóa.
- `src/rsa_defense.py`           : Phòng thủ RSA-OAEP (SHA-256 + MGF1 theo RFC 8017).
- `src/attacks/small_e.py`       : Tấn công 1 (e = 3 trực tiếp, Håstad Broadcast CRT & kịch bản đối chứng).
- `src/attacks/common_modulus.py`: Tấn công 2 (dùng chung modulus n & kịch bản đối chứng gcd != 1).
- `src/attacks/factoring.py`     : Tấn công 3 (Pollard's Rho Brent, Fermat, Pollard's p-1, Trial Division).
- `src/benchmark.py`             : Đo thời gian phân tích thừa số 32–128 bit (`pollard_rho` & `sympy`) và vẽ biểu đồ.
- `server.py` & `web/`           : Giao diện Web Demo cục bộ (5 chương Editorial, HTML/CSS/JS thuần).
- `config/benchmark_config.json` : Cấu hình các mốc bit (32..128), số lần thử và timeout.
- `data/demo_keys/`              : Khóa thử nghiệm sinh riêng cho demo ("CHỈ DÙNG ĐỂ DEMO").
- `tests/test_rsa.py`, `test_tv4.py`: 27 ca kiểm thử (chuẩn, biên, lỗi, tấn công, phòng thủ & Web API).
- `evidence/attack_demo_logs.txt`: Log đầy đủ kết quả chạy demo 4 phần.
- `evidence/benchmark_results.csv`: Bảng số liệu đo thời gian phân tích thừa số 32–128 bit.
- `evidence/factoring_time_chart.png`: Biểu đồ thời gian phân tích thừa số (tuyến tính & log).

5. CÁCH TÁI HIỆN TỪNG KẾT QUẢ TRONG BÁO CÁO
- Ví dụ tính tay (p=61, q=53, e=17, d=2753) & RSA 1024-bit: xem Phần 1 khi chạy `python main.py`.
- 3 tấn công Textbook RSA & phòng thủ OAEP: xem Phần 2 & Phần 3 trong `evidence/attack_demo_logs.txt`.
- Bảng số liệu & biểu đồ 32–128 bit: chạy `python main.py` (tự sinh CSV + PNG trong `evidence/`).
- Bảng 27 ca kiểm thử (`TC01–TC20` & `test_tv4.py`): chạy `python -m unittest discover -s tests -v`.
- Lưu ý về benchmark: với cấu hình mặc định (`pollard_rho`, timeout 5 giây), khóa 32–88 bit
  phân tích thành công; 96 và 104 bit được đo và hết giờ. Sau 2 mốc liên tiếp không thành công
  trọn vẹn (TIMEOUT hoặc PARTIAL), `src/benchmark.py` tự ghi TIMEOUT cho các mốc còn lại
  (112–128 bit) mà không chạy. Mỗi lần chạy sinh khóa mới nên mốc bắt đầu hết giờ có thể lệch
  so với CSV đã lưu. Muốn có số liệu đủ 32–128 bit: tăng "timeout_seconds", hoặc đổi
  "method": "sympy" (cần cài sympy) trong `config/benchmark_config.json`.

6. GIỚI HẠN ĐÃ BIẾT
- RSA-OAEP tự cài không dừng sớm khi dò padding và dùng một thông báo lỗi chung, nhưng Python
  không đảm bảo thời gian chạy hằng định, nên chưa chống được hoàn toàn tấn công kênh kề
  thời gian. Hệ thống thực tế nên dùng thư viện đã kiểm định (`cryptography`).
- Textbook RSA mã hóa số nguyên nên các byte 0x00 ở đầu bản rõ không được giữ lại khi giải mã
  văn bản (`decrypt_text`); không ảnh hưởng tới văn bản UTF-8 thông thường.

7. LƯU Ý ĐẠO ĐỨC & AN TOÀN
- Mọi khóa trong `data/demo_keys/` là khóa thử nghiệm sinh mới hoàn toàn, chỉ dùng cho mục đích học thuật.
- Không hard-code khóa bí mật trong mã nguồn; toàn bộ sinh số ngẫu nhiên dùng `secrets`.
