"""
Tệp: docs/build_report_docx.py
Mô tả:
    Sinh báo cáo đồ án cuối kỳ `BaoCao.docx` cho Nhóm 06 - Đề tài 08 (ĐT08)
    theo đúng mẫu bìa Đại học Đà Nẵng - Trường Đại học Sư phạm - Khoa Toán - Tin:
    - Font Times New Roman 13pt, giãn dòng 1.3, căn lề rộng (Trái 3.5cm, Phải/Trên/Dưới 2.5cm)
    - Đầu các ý liệt kê đều dùng dấu gạch ngang (-)
    - 100% bảng biểu có nền màu trắng (không tô màu background), viền đen mảnh
    - Chèn 5 ảnh chụp thực tế từ Web Demo + unittest_pass.png + factoring_time_chart.png vào phần giải thích
    - Đưa toàn bộ mã nguồn vào phần Phụ lục A ở cuối tài liệu
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import List, Sequence

import docx
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
OUT_DOCX = ROOT / "BaoCao.docx"

BLUE_TITLE = RGBColor(0x00, 0x00, 0x99)
BLACK = RGBColor(0x00, 0x00, 0x00)
MUTED = RGBColor(0x55, 0x55, 0x55)


def set_cell_white_and_border(cell) -> None:
    """Đảm bảo ô bảng có nền trắng tuyệt đối (không background màu) và viền đen mảnh."""
    tcPr = cell._tc.get_or_add_tcPr()

    # Xóa shading cũ nếu có và đặt nền trắng rõ ràng
    for old_shd in tcPr.findall(qn("w:shd")):
        tcPr.remove(old_shd)
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), "FFFFFF")
    tcPr.append(shd)

    # Đặt viền đen mảnh 0.5pt (sz=4)
    for old_b in tcPr.findall(qn("w:tcBorders")):
        tcPr.remove(old_b)
    borders = OxmlElement("w:tcBorders")
    for side in ("top", "left", "bottom", "right"):
        edge = OxmlElement(f"w:{side}")
        edge.set(qn("w:val"), "single")
        edge.set(qn("w:sz"), "4")
        edge.set(qn("w:space"), "0")
        edge.set(qn("w:color"), "000000")
        borders.append(edge)
    tcPr.append(borders)

    # Canh lề trong ô thoáng mắt
    tcMar = OxmlElement("w:tcMar")
    for side, val in (("top", "80"), ("bottom", "80"), ("left", "120"), ("right", "120")):
        node = OxmlElement(f"w:{side}")
        node.set(qn("w:w"), val)
        node.set(qn("w:type"), "dxa")
        tcMar.append(node)
    tcPr.append(tcMar)


def add_cover_page_border(section) -> None:
    """Thêm khung viền xanh dương đậm quanh trang bìa giống mẫu Trường ĐH Sư phạm."""
    sectPr = section._sectPr
    pgBorders = OxmlElement("w:pgBorders")
    pgBorders.set(qn("w:offsetFrom"), "page")
    for side in ("top", "left", "bottom", "right"):
        edge = OxmlElement(f"w:{side}")
        edge.set(qn("w:val"), "single")
        edge.set(qn("w:sz"), "18")
        edge.set(qn("w:space"), "24")
        edge.set(qn("w:color"), "000099")
        pgBorders.append(edge)
    sectPr.append(pgBorders)


def set_page_margins(section, top: float, bottom: float, left: float, right: float) -> None:
    section.page_width = Cm(21.0)
    section.page_height = Cm(29.7)
    section.top_margin = Cm(top)
    section.bottom_margin = Cm(bottom)
    section.left_margin = Cm(left)
    section.right_margin = Cm(right)


def add_run(p, text: str, size: float = 13, bold: bool = False, italic: bool = False, underline: bool = False, color: RGBColor = BLACK, font: str = "Times New Roman"):
    r = p.add_run(text)
    r.font.name = font
    r.font.size = Pt(size)
    r.bold = bold
    r.italic = italic
    r.underline = underline
    r.font.color.rgb = color
    rPr = r._r.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.append(rFonts)
    rFonts.set(qn("w:ascii"), font)
    rFonts.set(qn("w:hAnsi"), font)
    rFonts.set(qn("w:cs"), font)
    return r


def add_heading_1(doc: docx.Document, text: str, page_break: bool = False) -> None:
    if page_break:
        doc.add_page_break()
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(14)
    p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.line_spacing = 1.3
    p.paragraph_format.keep_with_next = True
    add_run(p, text.upper(), size=14, bold=True, color=BLUE_TITLE)


def add_heading_2(doc: docx.Document, text: str) -> None:
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(10)
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.line_spacing = 1.3
    p.paragraph_format.keep_with_next = True
    add_run(p, text, size=13, bold=True, color=BLACK)


def add_body(doc: docx.Document, text: str, bold_prefix: str = "") -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.line_spacing = 1.3
    if bold_prefix:
        add_run(p, bold_prefix, size=13, bold=True)
    add_run(p, text, size=13)


def add_dash(doc: docx.Document, text: str, bold_prefix: str = "") -> None:
    """Thêm đoạn liệt kê bắt đầu bằng dấu gạch ngang (-) theo đúng yêu cầu."""
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.left_indent = Cm(0.6)
    p.paragraph_format.first_line_indent = Cm(-0.35)
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(5)
    p.paragraph_format.line_spacing = 1.3
    add_run(p, "- ", size=13)
    if bold_prefix:
        add_run(p, bold_prefix, size=13, bold=True)
    add_run(p, text, size=13)


def add_code_block(doc: docx.Document, code_text: str) -> None:
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.5)
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.line_spacing = 1.15
    add_run(p, code_text.rstrip(), size=9.5, font="Consolas")


def add_figure(doc: docx.Document, img_path: Path, caption: str, width_cm: float = 14.5) -> None:
    if not img_path.exists():
        add_dash(doc, f"[Thiếu ảnh minh chứng: {img_path}]")
        return
    p_img = doc.add_paragraph()
    p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_img.paragraph_format.space_before = Pt(8)
    p_img.paragraph_format.space_after = Pt(3)
    p_img.paragraph_format.keep_with_next = True
    p_img.add_run().add_picture(str(img_path), width=Cm(width_cm))

    p_cap = doc.add_paragraph()
    p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_cap.paragraph_format.space_before = Pt(0)
    p_cap.paragraph_format.space_after = Pt(8)
    add_run(p_cap, caption, size=11.5, italic=True)


def add_white_table(
    doc: docx.Document,
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    col_widths_cm: Sequence[float] | None = None,
    font_size: float = 11.5,
) -> None:
    """Tạo bảng 100% nền trắng (không background màu), viền đen mảnh."""
    tbl = doc.add_table(rows=1 + len(rows), cols=len(headers))
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False

    # Hàng tiêu đề
    for j, h in enumerate(headers):
        cell = tbl.cell(0, j)
        set_cell_white_and_border(cell)
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(2)
        p.paragraph_format.space_after = Pt(2)
        p.paragraph_format.line_spacing = 1.15
        add_run(p, h, size=font_size, bold=True)
        if col_widths_cm:
            cell.width = Cm(col_widths_cm[j])

    # Hàng nội dung
    for i, row in enumerate(rows, start=1):
        for j, val in enumerate(row):
            cell = tbl.cell(i, j)
            set_cell_white_and_border(cell)
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.space_before = Pt(2)
            p.paragraph_format.space_after = Pt(2)
            p.paragraph_format.line_spacing = 1.15
            add_run(p, str(val), size=font_size)
            if col_widths_cm:
                cell.width = Cm(col_widths_cm[j])

    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.space_after = Pt(6)


def build_cover(doc: docx.Document) -> None:
    """Trang bìa chuẩn mẫu Đại học Đà Nẵng - Trường Đại học Sư phạm - Khoa Toán - Tin."""
    sec0 = doc.sections[0]
    set_page_margins(sec0, top=2.2, bottom=2.0, left=2.5, right=2.5)
    add_cover_page_border(sec0)

    def center_line(text: str, size: float, bold: bool = False, italic: bool = False, color: RGBColor = BLACK, before: float = 0, after: float = 4):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(before)
        p.paragraph_format.space_after = Pt(after)
        p.paragraph_format.line_spacing = 1.25
        add_run(p, text, size=size, bold=bold, italic=italic, color=color)
        return p

    center_line("ĐẠI HỌC ĐÀ NẴNG", 14, bold=False, before=6, after=2)
    center_line("TRƯỜNG ĐẠI HỌC SƯ PHẠM", 14, bold=True, before=0, after=6)
    center_line("Khoa Toán - Tin", 13.5, bold=True, before=0, after=4)
    center_line("————  ○  ————", 12, bold=False, before=0, after=18)

    # Khoảng trống chừa sẵn để bạn chèn Logo trường sau
    center_line("[Chèn Logo Trường Đại học Sư phạm - ĐH Đà Nẵng tại đây]", 11.5, italic=True, color=MUTED, before=34, after=38)

    center_line("ĐỒ ÁN AN TOÀN THÔNG TIN", 22, bold=True, color=BLUE_TITLE, before=12, after=10)

    p_dt = doc.add_paragraph()
    p_dt.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_dt.paragraph_format.space_before = Pt(0)
    p_dt.paragraph_format.space_after = Pt(20)
    p_dt.paragraph_format.line_spacing = 1.35
    add_run(p_dt, "ĐỀ TÀI:", size=14, bold=True, underline=True, color=BLUE_TITLE)
    add_run(
        p_dt,
        ' CÀI ĐẶT RSA TỪ ĐẦU VÀ CÁC TẤN CÔNG RSA "SÁCH GIÁO KHOA" (ĐT08)',
        size=14,
        bold=True,
        color=BLUE_TITLE,
    )

    # Bảng thông tin 6 thành viên & Giảng viên hướng dẫn (nền trắng 100%, viền đen mảnh y hệt mẫu)
    members = [
        ("Lê Hữu Tài Chinh", "24CNTT1", "3120224019"),
        ("Nguyễn Tuấn Nhật Thanh", "24CNTT", "3120224132"),
        ("Nguyễn Quốc Tín", "24CNTT", "3120224145"),
        ("Lê Văn Mạnh", "24CNTT", "3120224094"),
        ("Phan Văn Hợp", "24CNTT", "3120224064"),
        ("Lê Dương Hoàng Hải", "24CNTT", "3120224042"),
    ]

    tbl = doc.add_table(rows=8, cols=4)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False
    widths = [4.4, 5.6, 2.4, 3.2]

    # Hàng 0: Nhóm 06 - 24CNTT (gộp 4 cột)
    top_cell = tbl.cell(0, 0).merge(tbl.cell(0, 3))
    set_cell_white_and_border(top_cell)
    p0 = top_cell.paragraphs[0]
    p0.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_run(p0, "Nhóm 06 - Học phần An toàn Thông tin (31221010)", size=12.5, bold=True)

    # Gộp cột 0 từ hàng 1 đến hàng 6 cho "Sinh viên thực hiện"
    sv_cell = tbl.cell(1, 0).merge(tbl.cell(6, 0))
    set_cell_white_and_border(sv_cell)
    sv_cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
    psv = sv_cell.paragraphs[0]
    psv.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_run(psv, "Sinh viên thực hiện", size=12.5)

    for idx, (name, cls, mssv) in enumerate(members, start=1):
        for col_i, val in ((1, name), (2, cls), (3, mssv)):
            c = tbl.cell(idx, col_i)
            set_cell_white_and_border(c)
            c.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            p = c.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            add_run(p, val, size=12)

    # Hàng 7: Giảng viên hướng dẫn | Đoàn Duy Bình
    gv_lbl = tbl.cell(7, 0)
    set_cell_white_and_border(gv_lbl)
    pgv1 = gv_lbl.paragraphs[0]
    pgv1.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_run(pgv1, "Giảng viên hướng dẫn", size=12.5)

    gv_val = tbl.cell(7, 1).merge(tbl.cell(7, 3))
    set_cell_white_and_border(gv_val)
    pgv2 = gv_val.paragraphs[0]
    pgv2.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_run(pgv2, "Đoàn Duy Bình", size=12.5, bold=True)

    for row in tbl.rows:
        for j, w in enumerate(widths):
            row.cells[j].width = Cm(w)

    center_line("Đà Nẵng, tháng 12/2026", 13, italic=True, before=42, after=0)


def load_benchmark_rows() -> List[List[str]]:
    csv_path = ROOT / "evidence" / "benchmark_results.csv"
    by_bit: dict[str, dict[str, str]] = {}
    if csv_path.exists():
        with csv_path.open("r", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                b = r["key_bits"]
                by_bit.setdefault(b, {})
                algo = r["algorithm"]
                avg = r["avg_seconds"] or "—"
                st = f"{r['status']} ({r['succeeded']}/{r['trials']})"
                by_bit[b][f"{algo}_avg"] = avg
                by_bit[b][f"{algo}_st"] = st
    out: List[List[str]] = []
    for b in sorted(by_bit.keys(), key=int):
        d = by_bit[b]
        out.append([
            b,
            d.get("pollard_rho_avg", "—"),
            d.get("pollard_rho_st", "—"),
            d.get("sympy_avg", "—"),
            d.get("sympy_st", "—"),
        ])
    return out


def build_report() -> None:
    doc = docx.Document()

    # Trang bìa (Section 0)
    build_cover(doc)

    # Section 1: Nội dung chính với lề rộng (Trái 3.5 cm, Phải 2.5 cm, Trên 2.5 cm, Dưới 2.5 cm), không khung bìa
    sec1 = doc.add_section(WD_SECTION.NEW_PAGE)
    set_page_margins(sec1, top=2.5, bottom=2.5, left=3.5, right=2.5)
    # Xóa pgBorders kế thừa từ trang bìa (nếu có)
    for b in sec1._sectPr.findall(qn("w:pgBorders")):
        sec1._sectPr.remove(b)

    # MỤC LỤC TÓM TẮT
    add_heading_1(doc, "Mục lục", page_break=False)
    for line in [
        "1. Giới thiệu bài toán, phạm vi và môi trường thực nghiệm",
        "2. Cơ sở lý thuyết và Mô hình mối đe dọa (Threat Model)",
        "3. Thiết kế hệ thống, giao diện Web và mã giả thuật toán",
        "4. Cài đặt và các biện pháp thực hành lập trình an toàn",
        "5. Kiểm thử, tấn công thử, phòng thủ và kết quả thực nghiệm",
        "6. Đánh giá tổng kết và trả lời câu hỏi trọng tâm",
        "7. Phân công công việc, đóng góp và nhật ký thực hiện",
        "8. Tài liệu tham khảo và khai báo sử dụng công cụ AI",
        "Phụ lục A. Mã nguồn cốt lõi của hệ thống ĐT08",
    ]:
        add_dash(doc, line)

    # =========================================================================
    # MỤC 1: GIỚI THIỆU BÀI TOÁN
    # =========================================================================
    add_heading_1(doc, "1. Giới thiệu bài toán, phạm vi và môi trường thực nghiệm", page_break=True)

    add_heading_2(doc, "1.1. Câu hỏi trọng tâm")
    add_body(
        doc,
        "Hệ mật khóa công khai RSA (Rivest–Shamir–Adleman) được sử dụng rộng rãi trong bảo mật truyền thông, chữ ký số và trao đổi khóa. Tuy nhiên, việc cài đặt đúng công thức toán học c = m^e mod n và m = c^d mod n không tự động đảm bảo an toàn trong thực tế. Đồ án này tập trung nghiên cứu, mô phỏng và trả lời câu hỏi trọng tâm: \"Những cách dùng RSA nào bị phá dù thuật toán đúng?\"",
    )

    add_heading_2(doc, "1.2. Phạm vi và giả định thực nghiệm")
    add_dash(doc, "Cài đặt hệ mật RSA từ đầu (không dùng thư viện mật mã cho phần lõi): kiểm tra nguyên tố Miller–Rabin (40 vòng), Euclid mở rộng tính nghịch đảo modulo, Bình phương và Nhân (Square-and-Multiply), kèm các hàm xuất bảng vết từng bước phục vụ đối chiếu và vấn đáp.", "Công việc 1 (Lõi RSA): ")
    add_dash(doc, "Tái hiện 3 tấn công kinh điển trên Textbook RSA (không có đệm ngẫu nhiên): (1) mũ công khai nhỏ e = 3 (trực tiếp m^3 < n và Håstad Broadcast CRT trên 3 người nhận); (2) dùng chung modulus n (Common Modulus Attack); (3) phân tích thừa số khóa ngắn bằng Pollard's Rho (Brent), Fermat (khi p, q gần nhau), Pollard's p - 1 và Trial Division.", "Công việc 2 (3 tấn công): ")
    add_dash(doc, "Đo thời gian phân tích thừa số theo độ dài khóa từ 32 đến 128 bit (bước 8 bit), đối chiếu thuật toán Pollard's Rho tự cài với sympy.factorint và vẽ biểu đồ thang tuyến tính cùng thang logarit.", "Công việc 3 (Benchmark): ")
    add_dash(doc, "Cài đặt chuẩn phòng thủ RSA-OAEP (SHA-256 + MGF1 theo RFC 8017) để chứng minh trước/sau phòng thủ và đối chiếu chéo với thư viện cryptography.", "Phòng thủ đối chứng: ")
    add_dash(doc, "Mọi thực nghiệm tấn công chỉ chạy cục bộ trên các cặp khóa demo do nhóm tự sinh (lưu riêng tại data/demo_keys/ kèm cảnh báo chỉ dùng để demo), tuyệt đối không sử dụng khóa thật hay tác động đến hệ thống ngoài phạm vi lab.", "Giả định & Đạo đức: ")

    add_heading_2(doc, "1.3. Môi trường thực nghiệm (Lab)")
    add_white_table(
        doc,
        ["Thành phần", "Thông số cấu hình thực tế"],
        [
            ["Hệ điều hành", "Windows 11 (phát triển, kiểm thử, Web Demo) và Linux 6.18.64 (đo benchmark 32–128 bit)"],
            ["Ngôn ngữ & Phiên bản", "Python 3.13.9 (Windows), Python 3.12.16 (Linux); TypeScript ES2020 biên dịch sẵn sang JavaScript"],
            ["Thư viện chuẩn Python", "secrets, hashlib, hmac, http.server, unittest, json, csv (chạy được toàn bộ lõi & Web với 0 gói ngoài)"],
            ["Thư viện mở rộng", "matplotlib >= 3.8.0 (vẽ biểu đồ); cryptography >= 42.0 (đối chiếu OAEP); sympy >= 1.12 (đối chiếu 32–128 bit)"],
            ["Kho mã nguồn Git", "https://github.com/derustdev/atttnhom6 (6 thành viên, quản lý nhánh & Pull Request)"],
        ],
        col_widths_cm=[4.5, 10.5],
    )

    # =========================================================================
    # MỤC 2: CƠ SỞ LÝ THUYẾT & MÔ HÌNH MỐI ĐE DỌA
    # =========================================================================
    add_heading_1(doc, "2. Cơ sở lý thuyết và Mô hình mối đe dọa", page_break=True)

    add_heading_2(doc, "2.1. Toán học cốt lõi của hệ mật RSA")
    add_dash(doc, "Chọn hai số nguyên tố lớn phân biệt p, q bằng nguồn ngẫu nhiên an toàn secrets. Tính modulus n = p * q và hàm Euler phi(n) = (p - 1)(q - 1). Chọn số mũ công khai e sao cho 1 < e < phi(n) và gcd(e, phi(n)) = 1. Dùng thuật toán Euclid mở rộng tìm khóa bí mật d = e^(-1) mod phi(n).", "Sinh khóa: ")
    add_dash(doc, "Với bản rõ dạng số nguyên 0 <= m < n, Textbook RSA tính bản mã c = m^e mod n và giải mã m = c^d mod n nhờ thuật toán Bình phương và Nhân có độ phức tạp O(log e).", "Mã hóa và Giải mã: ")
    add_dash(doc, "Phân tích n - 1 = 2^s * d (với d lẻ). Ở mỗi vòng, chọn ngẫu nhiên a thuộc [2, n - 2] bằng secrets.randbelow(). Nếu a^d mod n != 1 và a^(2^r * d) mod n != n - 1 với mọi 0 <= r < s thì n chắc chắn là hợp số. Sau k = 40 vòng, xác suất nhận nhầm hợp số không vượt quá 4^(-40) xấp xỉ 2^(-80), loại bỏ hoàn toàn các hợp số Carmichael như 561, 1105, 1729.", "Kiểm tra nguyên tố Miller–Rabin: ")

    add_heading_2(doc, "2.2. Ví dụ tính tay với tham số nhỏ (p = 61, q = 53)")
    add_body(doc, "Để kiểm chứng tính đúng đắn của thuật toán trước khi chạy trên khóa 1024–2048 bit, nhóm thực hiện tính tay chi tiết và đối chiếu trực tiếp trong ca kiểm thử TC02:")
    add_dash(doc, "Tính modulus n = 61 * 53 = 3233 và phi(n) = (61 - 1)(53 - 1) = 60 * 52 = 3120.")
    add_dash(doc, "Chọn e = 17 (thỏa gcd(17, 3120) = 1). Chia Euclid liên tiếp: 3120 = 183*17 + 9; 17 = 1*9 + 8; 9 = 1*8 + 1. Thế ngược lại thu được 1 = 2*3120 - 367*17, suy ra khóa bí mật d = -367 mod 3120 = 2753 (kiểm tra: 17 * 2753 = 46801 = 15 * 3120 + 1).")
    add_dash(doc, "Mã hóa bản rõ m = 65 với e = 17 = (10001)_2 = 16 + 1: 65^2 = 992, 65^4 = 1152, 65^8 = 1456, 65^16 = 2200 (mod 3233). Suy ra c = (2200 * 65) mod 3233 = 2790.")
    add_dash(doc, "Giải mã bản mã c = 2790: m' = 2790^2753 mod 3233 = 65, khớp hoàn toàn bản rõ gốc.")

    add_heading_2(doc, "2.3. Cơ chế toán học của 3 tấn công Textbook RSA và phòng thủ OAEP")
    add_dash(doc, "Khi e = 3 và bản rõ ngắn sao cho m^3 < n, phép lấy dư mod n không xảy ra nên c = m^3; kẻ tấn công lấy căn bậc 3 nguyên chính xác để khôi phục m. Nếu m^3 >= n nhưng gửi cùng bản rõ m cho 3 người nhận có modulus n1, n2, n3 đôi một nguyên tố cùng nhau (cùng e = 3), kẻ tấn công dùng Định lý số dư Trung Hoa (CRT) ghép M = m^3 mod (n1*n2*n3) = m^3 rồi lấy căn bậc 3 (Håstad's Broadcast Attack).", "Tấn công 1 (Mũ nhỏ e = 3): ")
    add_dash(doc, "Khi hai bản mã c1 = m^e1 mod n và c2 = m^e2 mod n dùng chung modulus n với gcd(e1, e2) = 1, kẻ tấn công dùng Euclid mở rộng tìm (s1, s2) sao cho s1*e1 + s2*e2 = 1 rồi tính m = c1^s1 * c2^s2 mod n (xử lý số mũ âm bằng nghịch đảo modulo) mà không cần biết khóa bí mật d.", "Tấn công 2 (Dùng chung modulus n): ")
    add_dash(doc, "Pollard's Rho (Brent) phân tích n = p * q với độ phức tạp kỳ vọng O(n^(1/4)) = O(2^(b/4)). Ngoài ra, nếu |p - q| nhỏ, thuật toán Fermat tìm a = (p+q)/2 và b = (q-p)/2 trong vài bước; nếu p - 1 chỉ gồm các ước nguyên tố nhỏ (B-smooth), Pollard's p - 1 tách thừa số tức thì.", "Tấn công 3 (Phân tích thừa số): ")
    add_dash(doc, "RSA-OAEP (RFC 8017) áp dụng cấu trúc mặt nạ Feistel hai lớp với hàm băm SHA-256 và hàm sinh mặt nạ MGF1: trộn bản rõ (độ dài mLen <= k - 2*hLen - 2) với một seed ngẫu nhiên 32 byte từ secrets.token_bytes(32). Mỗi lần mã hóa sinh ra bản mã khác hẳn nhau (IND-CPA) và từ chối ngay mọi bản mã bị sửa đổi dù chỉ 1 bit.", "Phòng thủ RSA-OAEP: ")

    add_heading_2(doc, "2.4. Mô hình mối đe dọa (Threat Model)")
    add_white_table(
        doc,
        ["Thành phần", "Đặc tả trong mô hình mối đe dọa của ĐT08"],
        [
            ["Tài sản cần bảo vệ", "Nội dung bản rõ m, khóa bí mật d và cặp thừa số nguyên tố bí mật (p, q)."],
            ["Mục tiêu an toàn", "Bí mật (ngăn khôi phục m từ c) và Toàn vẹn bản mã (phát hiện, từ chối bản mã bị sửa đổi)."],
            ["Kẻ tấn công biết gì", "Mọi khóa công khai (n, e) (gồm nhiều khóa cùng e = 3 hoặc dùng chung n) và các bản mã c, c1, c2, c3 chặn được trên kênh truyền không an toàn."],
            ["Kẻ tấn công làm được gì", "Khai thác toán học (căn bậc 3, CRT, Euclid mở rộng), chạy phân tích thừa số trong giới hạn CPU, và chủ động sửa 1 byte bản mã trên đường truyền."],
            ["Ngoài phạm vi đề tài", "Tấn công kênh kề vật lý (đo công suất, điện từ, thời gian hằng định cấp phần cứng) và chiếm quyền bộ nhớ máy trạm."],
        ],
        col_widths_cm=[4.2, 10.8],
    )

    # =========================================================================
    # MỤC 3: THIẾT KẾ HỆ THỐNG, GIAO DIỆN WEB & MÃ GIẢ
    # =========================================================================
    add_heading_1(doc, "3. Thiết kế hệ thống, giao diện Web và mã giả thuật toán", page_break=True)

    add_heading_2(doc, "3.1. Kiến trúc 3 lớp và định dạng tệp khóa")
    add_dash(doc, "Lớp lõi mật mã (src/): tách rõ math_utils.py (toán học + hàm *_trace), rsa_core.py (sinh khóa, validate_rsa_params, Textbook RSA), attacks/* (3 kịch bản tấn công + đối chứng), benchmark.py (đo 32–128 bit) và rsa_defense.py (RSA-OAEP chuẩn RFC 8017).")
    add_dash(doc, "Lớp điều khiển và giao diện: main.py cung cấp CLI 1 lệnh (python main.py và --interactive); server.py mở máy chủ HTTP cục bộ bằng http.server chuẩn Python phục vụ giao diện TypeScript trong thư mục web/ qua 8 REST API JSON.")
    add_dash(doc, "Định dạng dữ liệu khóa: khóa thử nghiệm được lưu tách biệt trong data/demo_keys/*.json dưới dạng chuỗi thập phân cho các số nguyên lớn (tránh sai số dấu phẩy động) kèm trường notice cảnh báo chỉ dùng cho demo.")

    add_heading_2(doc, "3.2. Thiết kế giao diện Web Demo thực nghiệm (TypeScript)")
    add_body(doc, "Nhằm hỗ trợ trình bày trực quan, đổi tham số nhanh khi vấn đáp và đảm bảo khả năng truy cập (WAI-ARIA tabs, phím mũi tên, đồng bộ URL hash, vòng focus rõ ràng, xem đầy đủ chuỗi hex qua thẻ <details>), nhóm xây dựng giao diện Web 5 tab gọi trực tiếp các hàm trong src/ thông qua server.py:")
    add_figure(
        doc,
        ROOT / "evidence" / "web_screenshots" / "web_01_rsa_hand.png",
        "Hình 3.1 — Giao diện Tab 1: Sinh khóa & mã hóa RSA 512-bit (trái) và kiểm chứng ví dụ tính tay p = 61, q = 53 kèm vết Bình phương & Nhân (phải).",
        width_cm=14.6,
    )
    add_figure(
        doc,
        ROOT / "evidence" / "web_screenshots" / "web_02_trace.png",
        "Hình 3.2 — Giao diện Tab 2: Trích xuất bảng vết từng vòng lặp Miller–Rabin phát hiện hợp số Carmichael n = 561 ngay ở cơ số a = 2.",
        width_cm=14.6,
    )

    add_heading_2(doc, "3.3. Mã giả 3 thuật toán cốt lõi")
    add_body(doc, "Dưới đây là mã giả tóm lược 3 thuật toán nền tảng tự cài đặt (mã nguồn Python chi tiết được trình bày đầy đủ tại Phụ lục A):")
    add_code_block(
        doc,
        """1) Bình phương và Nhân — mod_exp(base, exp, mod):
   result <- 1; cur <- base mod mod
   Trong khi exp > 0:
       Nếu (exp AND 1) == 1 thì result <- (result * cur) mod mod
       cur <- (cur * cur) mod mod
       exp <- exp >> 1
   Trả về result

2) Euclid mở rộng (lặp) — extended_gcd(a, b):
   (old_r, r) <- (a, b); (old_s, s) <- (1, 0); (old_t, t) <- (0, 1)
   Trong khi r != 0:
       q <- old_r div r
       (old_r, r) <- (r, old_r - q * r)
       (old_s, s) <- (s, old_s - q * s)
       (old_t, t) <- (t, old_t - q * t)
   Chuẩn hóa dấu nếu old_r < 0; Trả về (old_r, old_s, old_t)

3) Kiểm tra nguyên tố Miller–Rabin — is_probable_prime(n, rounds=40):
   Sàng nhanh với danh sách số nguyên tố nhỏ 2..251; phân tích n - 1 = 2^s * d (d lẻ)
   Lặp rounds lần:
       a <- secrets.randbelow(n - 3) + 2
       x <- mod_exp(a, d, n)
       Nếu x == 1 hoặc x == n - 1 thì chuyển vòng kế tiếp
       Lặp (s - 1) lần: x <- (x * x) mod n; nếu x == n - 1 thì qua vòng
       Nếu không gặp n - 1 thì trả về False (hợp số)
   Trả về True""",
    )

    # =========================================================================
    # MỤC 4: CÀI ĐẶT & THỰC HÀNH AN TOÀN
    # =========================================================================
    add_heading_1(doc, "4. Cài đặt và các biện pháp thực hành lập trình an toàn", page_break=True)

    add_heading_2(doc, "4.1. Phân tách phần tự cài đặt và phần dùng thư viện chuẩn")
    add_white_table(
        doc,
        ["Module / Tệp", "Phân loại", "Giải thích chức năng & Thư viện sử dụng"],
        [
            ["src/math_utils.py", "Tự cài đặt 100%", "mod_exp, extended_gcd, mod_inverse, is_probable_prime, generate_prime, integer_nth_root và 3 hàm *_trace."],
            ["src/rsa_core.py", "Tự cài đặt 100%", "Sinh khóa kiểm tra p != q và khoảng cách |p - q|, validate_rsa_params, mã hóa/giải mã Textbook RSA, JSON khóa."],
            ["src/attacks/*.py", "Tự cài đặt 100%", "Small-e (trực tiếp + Håstad CRT + đối chứng), Common Modulus (+ đối chứng gcd != 1), Pollard's Rho, Fermat, Pollard p - 1."],
            ["src/rsa_defense.py", "Tự cài + Đối chiếu chuẩn", "Cài đặt RSA-OAEP (SHA-256 + MGF1) theo RFC 8017 bằng hashlib, secrets, hmac; đối chiếu chéo 2 chiều với cryptography >= 42.0."],
            ["src/benchmark.py", "Kết hợp", "Đo thời gian bằng time.perf_counter(), đối chiếu pollard_rho tự cài với sympy >= 1.12, vẽ biểu đồ bằng matplotlib >= 3.8."],
            ["server.py & web/app.ts", "Thư viện chuẩn + TS", "ThreadingHTTPServer phục vụ 8 API JSON; frontend TypeScript strict biên dịch sẵn sang web/app.js (chạy 0 gói ngoài)."],
        ],
        col_widths_cm=[3.8, 3.2, 8.0],
    )

    add_heading_2(doc, "4.2. Giải thích các cơ chế thực hành an toàn đã áp dụng")
    add_dash(doc, "Toàn bộ quá trình sinh số nguyên tố (secrets.randbits), chọn cơ số Miller–Rabin (secrets.randbelow) và tạo seed ngẫu nhiên 32 byte cho OAEP (secrets.token_bytes) đều dùng module secrets từ nguồn CSPRNG của hệ điều hành. Kiểm tra toàn bộ src/ xác nhận không có bất kỳ lời gọi import random nào.", "1) Sinh số ngẫu nhiên an toàn bằng secrets: ")
    add_dash(doc, "Không viết cứng (hard-code) bất kỳ khóa bí mật nào trong mã nguồn. Các khóa phục vụ demo được sinh mới và lưu trong data/demo_keys/*.json có nhãn cảnh báo rõ ràng.", "2) Quản lý khóa demo tách biệt: ")
    add_dash(doc, "Trong hàm oaep_decrypt (Phụ lục A.5), nhóm kiểm tra mã băm nhãn lHash bằng hmac.compare_digest() (so sánh thời gian hằng), duyệt hết phần đệm PS không dừng sớm theo nhánh và gom mọi trường hợp lỗi (sai khóa, sai nhãn, thiếu byte, sửa 1 bit) vào duy nhất một thông báo lỗi chung nhằm giảm thiểu rò rỉ thông tin kiểu Padding Oracle.", "3) Chống lộ thông tin khi giải mã OAEP: ")
    add_dash(doc, "Cả lớp lõi Python lẫn lớp API server.py đều kiểm tra đầu vào chặt chẽ (từ chối thông điệp rỗng, m >= n, khóa quá ngắn, JSON lỗi) và xử lý ngoại lệ bằng try/except, không làm sập chương trình và không để lộ tham số p, q, d.", "4) Kiểm tra đầu vào & xử lý lỗi an toàn: ")

    # =========================================================================
    # MỤC 5: KIỂM THỬ, TẤN CÔNG THỬ, PHÒNG THỦ & KẾT QUẢ
    # =========================================================================
    add_heading_1(doc, "5. Kiểm thử, tấn công thử, phòng thủ và kết quả thực nghiệm", page_break=True)

    add_heading_2(doc, "5.1. Bộ 27 ca kiểm thử tự động và minh chứng thực thi")
    add_body(doc, "Nhóm xây dựng 27 ca kiểm thử tự động gồm TC01–TC20 trong tests/test_rsa.py và 7 ca trong tests/test_tv4.py (vượt yêu cầu tối thiểu 10 ca). Toàn bộ ca kiểm thử đều đạt trạng thái PASS khi chạy bằng lệnh python -m unittest discover -s tests -v:")
    add_white_table(
        doc,
        ["Mã TC", "Loại", "Nội dung kiểm thử", "Kết quả"],
        [
            ["TC01–TC02", "Chuẩn", "mod_exp khớp pow(); extended_gcd & mod_inverse khớp ví dụ tính tay (d = 2753).", "PASS"],
            ["TC03–TC05", "Chuẩn", "Miller–Rabin loại hợp số Carmichael (561, 1105...); generate_prime đúng bit; mã hóa/giải mã 512-bit.", "PASS"],
            ["TC06–TC07", "Tấn công 1", "Phá Textbook RSA với e = 3 trực tiếp (m^3 < n) và Håstad Broadcast CRT (3 người nhận).", "PASS"],
            ["TC08", "Tấn công 2", "Common Modulus Attack trên cùng n với gcd(e1, e2) = 1 khôi phục bản rõ không cần d.", "PASS"],
            ["TC09", "Tấn công 3", "Pollard's Rho phá khóa 48-bit và Fermat phá khóa có p, q gần nhau.", "PASS"],
            ["TC10", "Phòng thủ", "Trước phòng thủ e = 3 bị phá; sau khi dùng RSA-OAEP sinh 2 bản mã khác nhau & chặn e = 3.", "PASS"],
            ["TC11–TC12", "Biên", "Từ chối thông điệp rỗng và thông điệp quá lớn (m >= n hoặc vượt giới hạn OAEP).", "PASS"],
            ["TC13–TC14", "Lỗi", "Sai khóa, sai nhãn, thiếu byte và sửa 1 byte bản mã OAEP đều bị từ chối với cùng 1 lỗi chung.", "PASS"],
            ["TC15", "An toàn", "Lưu & nạp cặp khóa demo qua JSON hoạt động chính xác, không hard-code khóa.", "PASS"],
            ["TC16", "Chuẩn", "Đối chiếu chéo 2 chiều RSA-OAEP với thư viện chuẩn cryptography (RFC 8017).", "PASS*"],
            ["TC17", "Chuẩn", "3 hàm *_trace của TV2 (mod_exp, extended_gcd, miller_rabin) khớp hàm chính.", "PASS"],
            ["TC18", "Đối chứng", "Tấn công thất bại khi m^3 >= n (1 người nhận) và khi gcd(e1, e2) != 1.", "PASS"],
            ["TC19", "Tấn công 3", "Fermat phá khóa 64-bit gần nhau (< 10 ms) và Pollard p - 1 phá thừa số trơn.", "PASS"],
            ["TC20", "Web API", "server.py trả HTTP 200 hợp lệ, 400 đầu vào/JSON sai, 404 route lạ.", "PASS"],
            ["TV4 (7 ca)", "Benchmark", "7 ca trong tests/test_tv4.py: kiểm tra giới hạn, số chẵn, nguyên tố, ghép mẫu CSV.", "PASS"],
        ],
        col_widths_cm=[2.3, 2.3, 8.6, 1.8],
        font_size=10.5,
    )
    add_dash(doc, "Ghi chú: TC16 đạt PASS trên môi trường đã cài gói tùy chọn cryptography (minh chứng Hình 5.1) và tự động SKIP an toàn khi chạy trên máy chưa cài gói này.")

    add_figure(
        doc,
        ROOT / "evidence" / "unittest_pass.png",
        "Hình 5.1 — Kết quả chạy bộ kiểm thử tự động trên terminal đạt PASS 100% (lưu tại evidence/unittest_pass.png).",
        width_cm=14.4,
    )

    add_heading_2(doc, "5.2. Kết quả 3 tấn công Textbook RSA và đối chứng trên giao diện Web")
    add_body(doc, "Hình 5.2 ghi nhận kết quả thực thi trực tiếp cả 3 kịch bản tấn công trên Tab 3 của giao diện Web Demo: (1) bản rõ ngắn SECRET_E3 bị khôi phục tức thì qua căn bậc 3; (2) bản rõ COMMON_MODULUS_LEAKED! bị giải mã không cần khóa d với hệ số Bézout s1 = 30841, s2 = -8; (3) khóa RSA 48-bit bị Pollard's Rho phân tích ra p, q và giải mã lại số bí mật chỉ trong 1.294 ms.")
    add_figure(
        doc,
        ROOT / "evidence" / "web_screenshots" / "web_03_attacks.png",
        "Hình 5.2 — Minh chứng chạy trực tiếp cả 3 tấn công Textbook RSA thành công trên giao diện Web Demo (Tab 3).",
        width_cm=13.5,
    )

    add_heading_2(doc, "5.3. Kết quả đối chứng Trước và Sau phòng thủ RSA-OAEP")
    add_body(doc, "Khi chuyển từ Textbook RSA sang RSA-OAEP (SHA-256 + MGF1) trên Tab 4 của Web Demo (Hình 5.3), cả 3 mục tiêu bảo vệ đều đạt: cùng một bản rõ SECRET_E3 mã hóa 2 lần tạo ra 2 bản mã hoàn toàn khác nhau, tấn công e = 3 bị chặn hoàn toàn, và khi giả lập kẻ tấn công lật 1 bit cuối bản mã thì hệ thống lập tức phát hiện và từ chối giải mã.")
    add_figure(
        doc,
        ROOT / "evidence" / "web_screenshots" / "web_04_oaep.png",
        "Hình 5.3 — Minh chứng kiểm chứng phòng thủ RSA-OAEP trên giao diện Web Demo (Tab 4): mã hóa ngẫu nhiên, chặn e = 3 và từ chối lật 1 bit.",
        width_cm=14.5,
    )

    add_heading_2(doc, "5.4. Kết quả đo thời gian phân tích thừa số khóa 32–128 bit")
    add_body(doc, "Nhóm tiến hành đo thời gian phân tích thừa số trên toàn dải 32–128 bit (bước 8 bit, 3 khóa mẫu/mốc, giới hạn 5 giây/mẫu cho pollard_rho) và đối chiếu trực tiếp với sympy.factorint trên cùng tập khóa mẫu:")
    add_white_table(
        doc,
        ["Độ dài khóa (bit)", "Pollard's Rho TB (s)", "Trạng thái Rho", "SymPy TB (s)", "Trạng thái SymPy"],
        load_benchmark_rows(),
        col_widths_cm=[2.8, 3.2, 3.2, 2.8, 3.0],
        font_size=10.5,
    )

    add_figure(
        doc,
        ROOT / "evidence" / "factoring_time_chart.png",
        "Hình 5.4 — Biểu đồ so sánh thời gian phân tích thừa số (thang log) và số lần thành công giữa Pollard's Rho tự cài và SymPy (32–128 bit).",
        width_cm=14.5,
    )
    add_figure(
        doc,
        ROOT / "evidence" / "web_screenshots" / "web_05_bench_tests.png",
        "Hình 5.5 — Giao diện Tab 5 hiển thị đồng thời biểu đồ Benchmark 32–128 bit và kết quả chạy trực tiếp 27 ca kiểm thử trên Web.",
        width_cm=12.0,
    )

    # =========================================================================
    # MỤC 6: ĐÁNH GIÁ
    # =========================================================================
    add_heading_1(doc, "6. Đánh giá tổng kết và trả lời câu hỏi trọng tâm", page_break=True)

    add_heading_2(doc, "6.1. Trả lời câu hỏi trọng tâm bằng số liệu thực nghiệm")
    add_body(doc, "Từ toàn bộ kết quả thực nghiệm, nhóm trả lời trực diện câu hỏi \"Những cách dùng RSA nào bị phá dù thuật toán đúng?\" với 4 nhóm sai lầm nghiêm trọng:")
    add_dash(doc, "Dùng Textbook RSA không đệm ngẫu nhiên với mũ công khai nhỏ e = 3: bị phá 100% dưới 1 ms bằng căn bậc 3 nguyên khi m^3 < n, hoặc bằng Håstad Broadcast CRT khi gửi cùng bản rõ cho 3 người nhận.")
    add_dash(doc, "Dùng chung modulus n cho nhiều cặp khóa có gcd(e1, e2) = 1: bị khôi phục trực tiếp bản rõ bằng Euclid mở rộng mà không cần tìm khóa bí mật d.")
    add_dash(doc, "Sử dụng độ dài khóa quá ngắn: Pollard's Rho thuần Python phá khóa 32–88 bit trong 0.20 ms đến 1.26 s (thời gian tăng xấp xỉ 4 lần mỗi khi thêm 8 bit theo O(2^(b/4))); với sympy (ECM/SIQS), ngay cả khóa 128-bit vẫn bị phá chỉ trong trung bình 1.23 giây. Do đó thực tế bắt buộc dùng khóa >= 2048 bit.")
    add_dash(doc, "Sinh cặp số nguyên tố (p, q) quá gần nhau hoặc p - 1 có cấu trúc trơn: bị Fermat phá khóa 64-bit dưới 10 ms và Pollard p - 1 tách thừa số nhanh chóng.")

    add_heading_2(doc, "6.2. Điểm đã làm được, hạn chế và hướng mở rộng")
    add_dash(doc, "Hoàn thành đầy đủ 3 công việc bắt buộc của ĐT08, mở rộng thêm phòng thủ RSA-OAEP chuẩn RFC 8017, 27 ca kiểm thử tự động, benchmark đủ 32–128 bit và giao diện Web TypeScript tối giản chạy 0 gói ngoài.", "Điểm đã làm được: ")
    add_dash(doc, "Python là ngôn ngữ thông dịch nên chưa đảm bảo thời gian thực thi hằng định tuyệt đối (constant-time) để chống hoàn toàn tấn công kênh kề thời gian; Textbook RSA không giữ lại các byte 0x00 ở đầu chuỗi; giải mã chưa tích hợp kỹ thuật RSA blinding.", "Hạn chế & Rủi ro còn lại: ")
    add_dash(doc, "Bổ sung chữ ký số RSA-PSS, tối ưu giải mã bằng CRT kèm blinding chống timing side-channel, và mở rộng so sánh hiệu năng với mật mã đường cong Elliptic (ECDH / ECDSA P-256).", "Hướng mở rộng: ")

    # =========================================================================
    # MỤC 7: PHÂN CÔNG & ĐÓNG GÓP
    # =========================================================================
    add_heading_1(doc, "7. Phân công công việc và đóng góp của từng thành viên", page_break=True)

    add_heading_2(doc, "7.1. Bảng phân công và xác nhận của 6 thành viên")
    add_white_table(
        doc,
        ["Thành viên (MSSV)", "Công việc phụ trách", "Tệp / Hàm chính", "Tỷ lệ", "Chữ ký"],
        [
            ["Lê Hữu Tài Chinh\n3120224019\n@derustdev", "Trưởng nhóm; kiến trúc hệ thống, CLI 1 lệnh, Backend API, review & merge PR, đóng gói bài nộp.", "main.py, src/main.py, src/rsa_core.py, server.py, README.txt", "18%", ""],
            ["Nguyễn Tuấn Nhật Thanh\n3120224132\n@NTNThanh0609", "Lõi toán học RSA, 3 hàm vết *_trace, validate_rsa_params, lý thuyết & ví dụ tính tay.", "src/math_utils.py, src/rsa_core.py, docs/tv2/", "16%", ""],
            ["Nguyễn Quốc Tín\n3120224145\n@quoctin88jr", "Tấn công 1 (e = 3 & CRT), Tấn công 2 (Common Modulus), kịch bản đối chứng & Threat Model.", "src/attacks/small_e.py, common_modulus.py, evidence/tv3/", "16%", ""],
            ["Lê Văn Mạnh\n3120224094\n@let351862-max", "Tấn công 3 (Pollard's Rho, Fermat, Pollard p - 1), Benchmark 32–128 bit, 7 tests TV4.", "src/attacks/factoring.py, src/benchmark.py, tests/test_tv4.py", "17%", ""],
            ["Phan Văn Hợp\n3120224064\n@kurunetwork", "Tối ưu chống rò rỉ lỗi OAEP, mở rộng 20 tests TC16–TC20, đối chiếu cryptography, minh chứng.", "src/rsa_defense.py, tests/test_rsa.py, evidence/unittest_pass.png", "17%", ""],
            ["Lê Dương Hoàng Hải\n3120224042\n@hai2k6it", "Giao diện Web TypeScript tối giản, tích hợp /api/rsa/trace, nút Copy, tổng biên tập Slide.", "web/app.ts, web/app.js, web/index.html, web/style.css", "16%", ""],
        ],
        col_widths_cm=[3.6, 4.4, 3.8, 1.3, 1.9],
        font_size=10.5,
    )

    add_heading_2(doc, "7.2. Nhật ký thực hiện 3 tuần và lịch sử commit Git")
    add_dash(doc, "Tuần 1 (02/12 – 06/12/2026): Khởi tạo repo GitHub derustdev/atttnhom6, xây dựng khung RSA từ đầu, 3 tấn công cơ bản, phòng thủ RSA-OAEP và 15 ca kiểm thử nền; TV5 tối ưu thông báo lỗi chung OAEP qua PR #2.")
    add_dash(doc, "Tuần 2 (13/12 – 18/12/2026): Chia 5 nhánh độc lập trên GitHub. TV3 nộp PR #3 (kịch bản đối chứng tấn công 1 & 2); TV5 nộp PR #4 & #6 (mở rộng TC16–TC20); TV4 nộp PR #5 (Pollard p - 1, Fermat, benchmark 32–128 bit so sánh sympy); TV2 nộp PR #7 (3 hàm *_trace & validate_rsa_params).")
    add_dash(doc, "Tuần 3 (19/12 – 22/12/2026): Merge sạch toàn bộ nhánh vào main (27/27 tests OK); hoàn thiện giao diện Web TypeScript tối giản, tích hợp /api/rsa/trace, rà soát trợ năng Web (ARIA tabs, focus ring, mở xem hex đầy đủ); chụp 5 ảnh Web và hoàn thiện BaoCao.docx, Slide.pdf.")

    # =========================================================================
    # MỤC 8: TÀI LIỆU THAM KHẢO & KHAI BÁO AI
    # =========================================================================
    add_heading_1(doc, "8. Tài liệu tham khảo và khai báo sử dụng công cụ AI", page_break=False)

    add_heading_2(doc, "8.1. Tài liệu tham khảo (Chuẩn IEEE)")
    for ref in [
        "[1] M. Stamp, Information Security: Principles and Practice, 2nd ed., Chapter 4: Public Key Cryptography (RSA), John Wiley & Sons, 2011.",
        "[2] K. Moriarty, B. Kaliski, J. Jonsson, and A. Rusch, \"PKCS #1: RSA Cryptography Specifications Version 2.2,\" IETF RFC 8017, Nov. 2016.",
        "[3] E. Barker et al., \"Recommendation for Pair-Wise Key-Establishment Using Integer Factorization Cryptography,\" NIST SP 800-56B Rev. 2, Mar. 2019.",
        "[4] D. Boneh, \"Twenty Years of Attacks on the RSA Cryptosystem,\" Notices of the AMS, vol. 46, no. 2, pp. 203–213, Feb. 1999.",
        "[5] J. M. Pollard, \"A Monte Carlo method for factorization,\" BIT Numerical Mathematics, vol. 15, no. 3, pp. 331–334, Sep. 1975.",
        "[6] Python Software Foundation, \"secrets — Generate secure random numbers for managing secrets,\" Python 3.13 Documentation.",
    ]:
        add_dash(doc, ref)

    add_heading_2(doc, "8.2. Khai báo sử dụng công cụ AI")
    add_body(
        doc,
        "Nhóm khai báo trung thực có sử dụng công cụ AI (Antigravity / Gemini) để hỗ trợ: (1) gợi ý tổ chức cấu trúc thư mục và khung mã nguồn ban đầu; (2) rà soát thực hành lập trình an toàn và khả năng truy cập của giao diện Web TypeScript; (3) hỗ trợ tổng hợp bố cục tài liệu báo cáo và slide. Toàn bộ mã nguồn, kết quả đo thực nghiệm 32–128 bit và 27 ca kiểm thử đều do các thành viên trong nhóm trực tiếp kiểm chứng, chạy lại trên máy cục bộ và sẵn sàng giải thích, sửa tham số khi vấn đáp với giảng viên.",
    )

    # =========================================================================
    # PHỤ LỤC A: MÃ NGUỒN CỐT LÕI (KHÔNG TÍNH VÀO GIỚI HẠN 10–20 TRANG)
    # =========================================================================
    add_heading_1(doc, "Phụ lục A. Mã nguồn cốt lõi của hệ thống ĐT08", page_break=True)
    add_body(doc, "Phụ lục này trích dẫn mã nguồn chính của các module cốt lõi đã cài đặt trong thư mục src/ (toàn bộ mã nguồn đầy đủ, kiểm thử và giao diện Web nằm trong tệp nén nộp bài Nhom06_DT08.zip).")

    appendix_files = [
        ("A.1. Lõi toán học (src/math_utils.py — rút gọn phần cốt lõi)", ROOT / "src" / "math_utils.py", 1, 185),
        ("A.2. Hệ mật Textbook RSA (src/rsa_core.py — sinh khóa & mã hóa)", ROOT / "src" / "rsa_core.py", 1, 165),
        ("A.3. Tấn công mũ nhỏ e = 3 & Håstad CRT (src/attacks/small_e.py)", ROOT / "src" / "attacks" / "small_e.py", 1, 120),
        ("A.4. Tấn công dùng chung Modulus (src/attacks/common_modulus.py)", ROOT / "src" / "attacks" / "common_modulus.py", 1, 88),
        ("A.5. Phòng thủ RSA-OAEP chuẩn RFC 8017 (src/rsa_defense.py)", ROOT / "src" / "rsa_defense.py", 1, 175),
    ]

    for title, fpath, start_ln, end_ln in appendix_files:
        add_heading_2(doc, title)
        if fpath.exists():
            lines = fpath.read_text(encoding="utf-8").splitlines()
            snippet = "\n".join(lines[start_ln - 1 : end_ln])
            add_code_block(doc, snippet)

    doc.save(str(OUT_DOCX))
    print(f"Đã xuất thành công: {OUT_DOCX} ({OUT_DOCX.stat().st_size:,} bytes)")


if __name__ == "__main__":
    build_report()
