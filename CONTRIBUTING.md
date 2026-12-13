# Phân công & Hướng dẫn làm việc trên GitHub (Nhóm 06 – ĐT08)

Repo: `https://github.com/derustdev/atttnhom6`  
Trạng thái `main`: Đã hoàn thiện lõi RSA (`src/`), 3 tấn công, phòng thủ RSA-OAEP (đã tối ưu giảm rò rỉ thời gian), 15 ca kiểm thử (`tests/`) và Giao diện Web Editorial (`server.py` + `web/`).

---

## 1. Bảng phân công 5 nhánh còn thiếu

Mỗi thành viên nhận **1 nhánh đã được tạo sẵn trên GitHub** (không commit trực tiếp lên `main`):

| Thành viên | Nhánh GitHub | Công việc cụ thể | Sản phẩm bàn giao |
| :--- | :--- | :--- | :--- |
| **TV2** | `feat/tv2-tests-benchmark` | Thêm **TC16–TC18** vào `tests/test_rsa.py` (đối chiếu `cryptography`, kịch bản tấn công thất bại `m^3 >= n` & `gcd(e1,e2) != 1`, test API `server.py`); cài `cryptography` & `sympy` đo benchmark chuẩn 32–128 bit; chụp ảnh terminal test pass & ảnh Web lưu vào `evidence/`. | 18/18 test PASS + CSV/PNG/ảnh trong `evidence/` |
| **TV3** | `docs/tv3-report-part1` | Viết **Báo cáo Phần 1 (Mục 1–5)**: Bìa, Giới thiệu & cấu hình lab, Lý thuyết + ví dụ tính tay (`p=61, q=53, e=17, d=2753, m=65`) + **Mô hình mối đe dọa (Threat Model)**, Sơ đồ kiến trúc & Mã giả 3 thuật toán chính, Cài đặt & Thực hành an toàn (`secrets`, không hard-code). | `docs/BaoCao_Phan1.docx` (~6–9 trang) |
| **TV4** | `docs/tv4-report-part2-final` | Viết **Báo cáo Phần 2 (Mục 6–9)**: Bảng 18 ca kiểm thử, kết quả 3 tấn công trước/sau OAEP, bảng & biểu đồ 32–128 bit, **Đánh giá** (trả lời câu hỏi trọng tâm bằng số liệu), Bảng phân công có chữ ký cả 6 bạn, Tài liệu tham khảo (IEEE/APA) + khai báo AI; ghép phần TV3 & xuất **`BaoCao.pdf` (10–20 trang)**. | `BaoCao.pdf` (đủ 9 mục, 10–20 trang) |
| **TV5** | `docs/tv5-slides` | Thiết kế **12–15 slide** đồng bộ màu với giao diện Web (`#F6F5F0`, `#141414`, `#C84B31`) cho **10 phút thuyết trình**; chia kịch bản nói đều cho **6 người (~1,5 phút/người)**; soạn 1 trang ôn 3 bài tính tay vấn đáp. | `Slide.pdf` + kịch bản 6 người |
| **TV6** | `feat/tv6-video-polish` | Quay & dựng **`video_demo.mp4` (≤ 5 phút)** (chạy `python main.py`, `unittest` và thao tác 5 chương trên `http://127.0.0.1:8000`); rà soát chính tả/hiển thị `web/` + cập nhật tên tác giả thật ở đầu các tệp `.py`; test giải nén & chạy lại `Nhom06_DT08.zip` trên máy sạch. | `video_demo.mp4` (≤ 5 phút) + kiểm tra máy sạch |

*(Xem chi tiết từng minitask trong tệp `PHAN_CONG_MINITASK.txt`.)*

---

## 2. Cách lấy nhánh về làm và Push lên GitHub (Copy & chạy)

### Bước 1: Clone repo và chuyển sang nhánh của bạn
```bash
git clone https://github.com/derustdev/atttnhom6.git
cd atttnhom6
git fetch origin
git checkout <ten-nhanh-cua-ban>
```
*(Ví dụ TV2 chạy: `git checkout feat/tv2-tests-benchmark`)*

### Bước 2: Cấu hình tên & email cá nhân (bắt buộc để tính điểm Tiêu chí 7)
```bash
git config user.name "Ho Ten Cua Ban"
git config user.email "email_github_cua_ban@gmail.com"
```

### Bước 3: Chạy kiểm thử trước khi Push
```bash
python -m unittest discover -s tests -v
python main.py --no-benchmark
```

### Bước 4: Commit & Push lên nhánh của bạn
```bash
git add .
git commit -m "feat(tvX): mo ta ngan gon cong viec da lam"
git push origin <ten-nhanh-cua-ban>
```

### Bước 5: Mở Pull Request (PR)
Vào `https://github.com/derustdev/atttnhom6` → bấm **Compare & pull request** → chọn gộp từ `<ten-nhanh-cua-ban>` vào `main` để Trưởng nhóm review và merge.

---

## 3. Lưu ý trước khi đóng gói nộp `Nhom06_DT08.zip`
- Không dùng `import random` cho mật mã (chỉ dùng `secrets`).
- Không hard-code khóa bí mật trong mã nguồn.
- Ghi **Họ tên – MSSV** thật ở đầu các tệp mã nguồn bạn phụ trách.
- Bỏ `CONTRIBUTING.md` và `PHAN_CONG_MINITASK.txt` khỏi tệp `.zip` nộp bài cuối kỳ.
