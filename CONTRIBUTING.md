# Phân công CODE trên GitHub (Nhóm 06 – ĐT08)

Repo: `https://github.com/derustdev/atttnhom6`  
Nguyên tắc: **Mỗi thành viên phụ trách 1 cặp tệp code độc lập (không đụng nhau để tránh xung đột Git)**, có nhánh riêng trên GitHub, tự điền **Họ tên – MSSV** ở đầu tệp và mở Pull Request vào `main` để Trưởng nhóm (TV1) review & merge.

---

## 1. Bảng phân công 5 nhánh CODE cho TV2 → TV6

| Thành viên | GitHub | Nhánh GitHub | Tệp code phụ trách | Nhiệm vụ CODE cụ thể | Phần Báo cáo & Slide đi kèm |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TV1 (Trưởng nhóm)** | `@derustdev` (Lê Hữu Tài Chinh — `3120224019`) | `main` | `main.py`, `src/main.py`, `server.py`, `README.txt` | Dựng codebase nền, review & merge PR 5 nhánh, tích hợp cuối và đóng gói `Nhom06_DT08.zip`. | Mục 1, 2, 8 (Bìa, Giới thiệu, Bảng phân công + Git log). |
| **TV2** | `@NTNThanh0609` (Nguyễn Tuấn Nhật Thanh — `3120224132`) | `tv2-NTNThanh0609-math-trace` | `src/math_utils.py`, `src/rsa_core.py` | Thêm 3 hàm in từng bước (`mod_exp_trace`, `extended_gcd_trace`, `miller_rabin_trace`) và hàm kiểm tra tham số yếu `validate_rsa_params`. | Mục 3.1 (Lý thuyết + ví dụ tính tay `p=61, q=53`), Mục 4.2 (Mã giả) + 2 slide. |
| **TV3** | `@quoctin88jr` (Nguyễn Quốc Tín — `3120224145`) | `tv3-quoctin88jr-attacks-e3-common` | `src/attacks/small_e.py`, `src/attacks/common_modulus.py` | Thêm hàm đối chứng khi tấn công thất bại (`m^3 >= n` chỉ 1 người nhận; `gcd(e1, e2) != 1`) và hàm trả về chi tiết các bước giải CRT / Bézout `(s1, s2)`. | Mục 3.2 (Threat Model), Mục 6.2 (Tấn công 1 & 2) + 2 slide. |
| **TV4** | `@let351862-max` (Lê Văn Mạnh — `3120224094`) | `tv4-let351862-factoring-benchmark` | `src/attacks/factoring.py`, `src/benchmark.py`, `config/benchmark_config.json` | Cài thêm thuật toán **Pollard's p-1** (`pollards_p_minus_1`) và hàm demo **Fermat với p, q gần nhau** (`demo_fermat_close_primes`); chạy benchmark 32–128 bit (so sánh `pollard_rho` & `sympy`) xuất CSV + biểu đồ vào `evidence/`. | Mục 6.3 (Số liệu & biểu đồ), Mục 7 (Đánh giá & trả lời câu hỏi trọng tâm) + 2 slide. |
| **TV5** | `@kurunetwork` (Phan Văn Hợp — `3120224064`) | `tv5-kurunetwork-defense-tests` | `src/rsa_defense.py`, `tests/test_rsa.py` | Mở rộng bộ kiểm thử từ 15 lên **20 test cases (TC16–TC20)**: đối chiếu `cryptography`, test `*_trace` (TV2), test thất bại (TV3), test Fermat & Pollard `p-1` (TV4), test API `server.py`; chụp ảnh pass test lưu `evidence/unittest_pass.png`. | Mục 5 (Cài đặt & an toàn), Mục 6.1 & 6.4 (Bảng test & OAEP), Mục 9 (Tham khảo + AI) + 2 slide. |
| **TV6** | `@hai2k6it` (Lê Dương Hoàng Hải — `3120224042`) | `tv6-hai2k6it-web-ui` | `web/index.html`, `web/style.css`, `web/app.ts`, `server.py` | Thêm endpoint `/api/rsa/trace` trong `server.py` để hiển thị từng bước tính tay ngay trên Web; thêm nút **Sao chép kết quả (Copy)** trên các khung kết quả và tối ưu hiển thị máy chiếu. | Mục 4.1 (Sơ đồ kiến trúc & Web), tổng biên tập `BaoCao.pdf` & `Slide.pdf`, quay `video_demo.mp4` (≤ 5 phút). |

---

## 2. Hướng dẫn lấy nhánh CODE về làm và Push lên GitHub

### Bước 1: Clone repo và chuyển đúng nhánh của bạn
```bash
git clone https://github.com/derustdev/atttnhom6.git
cd atttnhom6
git fetch origin
git checkout <ten-nhanh-cua-ban>
```
*(Ví dụ: TV2 chạy `git checkout tv2-NTNThanh0609-math-trace`)*

### Bước 2: Cấu hình tên & email GitHub cá nhân (bắt buộc để tính điểm Tiêu chí 7)
```bash
git config user.name "Ho Ten Cua Ban"
git config user.email "email_github_cua_ban@gmail.com"
```

### Bước 3: Code, điền tên tác giả & chạy kiểm thử trước khi Push
- Đổi dòng `Tác giả:` ở đầu tệp bạn phụ trách thành `Họ tên - MSSV`.
- Chỉ dùng `secrets` (tuyệt đối không `import random`), không hard-code khóa bí mật.
- Chạy kiểm thử đảm bảo không làm hỏng chức năng cũ:
```bash
python -m unittest discover -s tests -v
python main.py --no-benchmark
```

### Bước 4: Commit & Push lên nhánh của bạn
```bash
git add .
git commit -m "feat(tvX): mo ta ngan gon phan code da bo sung"
git push origin <ten-nhanh-cua-ban>
```

### Bước 5: Mở Pull Request vào `main`
Vào `https://github.com/derustdev/atttnhom6` → bấm **Compare & pull request** → gộp `<ten-nhanh-cua-ban>` vào `main` để Trưởng nhóm review và merge.
