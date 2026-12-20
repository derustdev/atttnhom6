"use strict";
/**
 * Tệp: web/app.ts
 * Tác giả: @hai2k6it - TV6, Nhóm 06 (ĐT08)
 * Mô tả:
 *   Mã nguồn TypeScript cơ bản điều khiển giao diện Web Demo cho ĐT08:
 *   - Sinh khóa & Mã hóa/Giải mã RSA, Ví dụ tính tay
 *   - Xem từng bước thuật toán (/api/rsa/trace)
 *   - 3 Tấn công Textbook RSA & Phòng thủ RSA-OAEP
 *   - Hiển thị Benchmark 32–128 bit, chạy 27 Unit Tests & Sao chép kết quả (Copy)
 */
function escapeHtml(input) {
    return String(input ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
}
function getEl(id) {
    const el = document.getElementById(id);
    if (!el) {
        throw new Error(`Không tìm thấy phần tử #${id}`);
    }
    return el;
}
async function postJson(url, payload) {
    const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
    });
    const data = (await res.json());
    if (!res.ok) {
        throw new Error(data.error || `Lỗi HTTP ${res.status}`);
    }
    return data;
}
function attachCopyButton(container) {
    const copyBtn = container.querySelector(".btn-copy");
    if (!copyBtn)
        return;
    copyBtn.addEventListener("click", async () => {
        const plainText = container.innerText.replace(/Sao chép|Đã chép!/g, "").trim();
        try {
            await navigator.clipboard.writeText(plainText);
            copyBtn.textContent = "Đã chép!";
            setTimeout(() => {
                copyBtn.textContent = "Sao chép";
            }, 1400);
        }
        catch {
            copyBtn.textContent = "Không hỗ trợ";
        }
    });
}
function renderResult(el, title, rows, state = "ok", extraHtml = "") {
    el.classList.remove("hidden", "ok", "alert");
    el.classList.add(state);
    const statusCls = state === "alert" ? "status-alert" : "status-ok";
    const rowsHtml = rows
        .map(([label, val]) => `<tr><th>${escapeHtml(label)}</th><td>${val}</td></tr>`)
        .join("");
    el.innerHTML = `
    <div class="result-bar">
      <span class="${statusCls}">${escapeHtml(title)}</span>
      <button type="button" class="btn-copy">Sao chép</button>
    </div>
    <table class="kv-table"><tbody>${rowsHtml}</tbody></table>
    ${extraHtml}
  `;
    attachCopyButton(el);
}
function renderError(el, message) {
    renderResult(el, "LỖI ĐẦU VÀO", [["Chi tiết", escapeHtml(message)]], "alert");
}
// ---------------------------------------------------------------------------
// Điều hướng 5 Tab
// ---------------------------------------------------------------------------
document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
        const targetId = btn.dataset.tab;
        if (!targetId)
            return;
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        getEl(targetId).classList.add("active");
        if (targetId === "panel-bench") {
            void loadBenchmarkData();
        }
    });
});
// ---------------------------------------------------------------------------
// 1.1 RSA Demo
// ---------------------------------------------------------------------------
getEl("form-rsa-demo").addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = getEl("out-rsa-demo");
    const btn = e.currentTarget.querySelector("button");
    btn.disabled = true;
    try {
        const d = await postJson("/api/rsa/demo", {
            bits: Number(getEl("rsa-bits").value),
            e: Number(getEl("rsa-e").value),
            plaintext: getEl("rsa-msg").value,
        });
        const rows = [
            ["Khóa công khai", `<code>${d.bits} bit</code>, e = <code>${d.e}</code> (${d.elapsed_ms} ms)`],
            ["Modulus n", `<code>${escapeHtml(d.n_preview)}</code>`],
            ["Bản mã (hex)", `<code>${escapeHtml(d.ciphertext_hex)}</code>`],
            ["Giải mã", `<code>${escapeHtml(d.decrypted)}</code>`],
        ];
        if (d.warning) {
            rows.push(["Lưu ý tham số", escapeHtml(d.warning)]);
        }
        renderResult(out, d.verified ? "MÃ HÓA & GIẢI MÃ KHỚP 100%" : "SAI LỆCH", rows, "ok");
    }
    catch (err) {
        renderError(out, err.message);
    }
    finally {
        btn.disabled = false;
    }
});
// ---------------------------------------------------------------------------
// 1.2 Ví dụ tính tay
// ---------------------------------------------------------------------------
getEl("form-hand").addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = getEl("out-hand");
    try {
        const d = await postJson("/api/rsa/hand-example", {
            p: Number(getEl("hand-p").value),
            q: Number(getEl("hand-q").value),
            e: Number(getEl("hand-e").value),
            m: Number(getEl("hand-m").value),
        });
        const traceStr = (d.enc_steps || [])
            .map((s) => `B${s.step}(bit=${s.bit}): ${s.result_after}`)
            .join(" -> ");
        renderResult(out, d.verified ? "TÍNH TAY KHỚP KẾT QUẢ" : "KHÔNG KHỚP", [
            ["n và φ(n)", `n = ${d.p} × ${d.q} = <code>${d.n}</code>; φ(n) = <code>${d.phi}</code>`],
            ["Khóa bí mật d", `d = ${d.e}⁻¹ mod ${d.phi} = <code>${d.d}</code> (${d.gcd_steps_count} bước Euclid)`],
            ["Mã hóa c", `${d.m}<sup>${d.e}</sup> mod ${d.n} = <code>${d.c}</code>`],
            ["Vết nhân bình phương", `<code>${escapeHtml(traceStr)}</code>`],
            ["Giải mã m'", `${d.c}<sup>${d.d}</sup> mod ${d.n} = <code>${d.m_decrypted}</code>`],
        ]);
    }
    catch (err) {
        renderError(out, err.message);
    }
});
// ---------------------------------------------------------------------------
// 2. Xem từng bước thuật toán (/api/rsa/trace)
// ---------------------------------------------------------------------------
const traceAlgoSelect = getEl("trace-algo");
function updateTraceInputs() {
    const algo = traceAlgoSelect.value;
    const wrapA = getEl("wrap-trace-a");
    const wrapB = getEl("wrap-trace-b");
    const wrapN = getEl("wrap-trace-n");
    const inA = getEl("trace-a");
    const inB = getEl("trace-b");
    const inN = getEl("trace-n");
    if (algo === "mod_exp") {
        wrapA.style.display = "flex";
        wrapB.style.display = "flex";
        wrapN.style.display = "flex";
        inA.value = "3";
        inB.value = "13";
        inN.value = "17";
    }
    else if (algo === "extended_gcd") {
        wrapA.style.display = "flex";
        wrapB.style.display = "flex";
        wrapN.style.display = "none";
        inA.value = "17";
        inB.value = "3120";
    }
    else {
        wrapA.style.display = "none";
        wrapB.style.display = "none";
        wrapN.style.display = "flex";
        inN.value = "561";
    }
}
traceAlgoSelect.addEventListener("change", updateTraceInputs);
getEl("form-trace").addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = getEl("out-trace");
    const algo = traceAlgoSelect.value;
    try {
        const d = await postJson("/api/rsa/trace", {
            algo,
            a: Number(getEl("trace-a").value),
            b: Number(getEl("trace-b").value),
            n: Number(getEl("trace-n").value),
        });
        let tableHtml = "";
        if (d.steps.length > 0) {
            const cols = Object.keys(d.steps[0]);
            const head = cols.map((c) => `<th>${escapeHtml(c)}</th>`).join("");
            const body = d.steps
                .map((row) => {
                const cells = cols
                    .map((c) => {
                    const val = Array.isArray(row[c]) ? row[c].join(", ") : row[c];
                    return `<td><code>${escapeHtml(val ?? "-")}</code></td>`;
                })
                    .join("");
                return `<tr>${cells}</tr>`;
            })
                .join("");
            tableHtml = `<div class="table-wrap" style="margin-top:10px;"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
        }
        renderResult(out, "BẢNG VẾT TỪNG BƯỚC THUẬT TOÁN", [["Tóm tắt kết quả", `<code>${escapeHtml(d.summary)}</code>`]], "ok", tableHtml);
    }
    catch (err) {
        renderError(out, err.message);
    }
});
// ---------------------------------------------------------------------------
// 3. Ba tấn công Textbook RSA
// ---------------------------------------------------------------------------
getEl("form-small-e").addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = getEl("out-small-e");
    const btn = e.currentTarget.querySelector("button");
    btn.disabled = true;
    try {
        const d = await postJson("/api/attack/small-e", {
            mode: getEl("se-mode").value,
            plaintext: getEl("se-msg").value,
            bits: 512,
        });
        renderResult(out, d.success ? "TẤN CÔNG THÀNH CÔNG (BẢN RÕ BỊ LỘ)" : "KHÔNG PHÁ ĐƯỢC", [
            ["Kịch bản", escapeHtml(d.mode)],
            ["Bản rõ gốc", `<code>${escapeHtml(d.plaintext)}</code>`],
            ["Khôi phục được", `<code>${escapeHtml(d.recovered_text ?? "Không có")}</code>`],
            ["Giải thích", escapeHtml(d.detail)],
        ], d.success ? "alert" : "ok");
    }
    catch (err) {
        renderError(out, err.message);
    }
    finally {
        btn.disabled = false;
    }
});
getEl("form-common-mod").addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = getEl("out-common-mod");
    const btn = e.currentTarget.querySelector("button");
    btn.disabled = true;
    try {
        const d = await postJson("/api/attack/common-mod", {
            e1: Number(getEl("cm-e1").value),
            e2: Number(getEl("cm-e2").value),
            plaintext: getEl("cm-msg").value,
            bits: 512,
        });
        renderResult(out, d.success ? "TẤN CÔNG THÀNH CÔNG (KHÔNG CẦN KHÓA d)" : "THẤT BẠI", [
            ["Hệ số Bézout", `s₁ = <code>${d.s1}</code>, s₂ = <code>${d.s2}</code>`],
            ["Bản rõ gốc", `<code>${escapeHtml(d.plaintext)}</code>`],
            ["Khôi phục được", `<code>${escapeHtml(d.recovered_text ?? "Không có")}</code>`],
            ["Giải thích", escapeHtml(d.detail)],
        ], d.success ? "alert" : "ok");
    }
    catch (err) {
        renderError(out, err.message);
    }
    finally {
        btn.disabled = false;
    }
});
getEl("form-factoring").addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = getEl("out-factoring");
    const btn = e.currentTarget.querySelector("button");
    btn.disabled = true;
    try {
        const d = await postJson("/api/attack/factoring", {
            bits: Number(getEl("fac-bits").value),
            method: getEl("fac-method").value,
            secret_num: Number(getEl("fac-secret").value),
        });
        renderResult(out, d.success ? `PHÁ KHÓA THÀNH CÔNG TRONG ${d.elapsed_ms} MS` : "VƯỢT THỜI GIAN CHO PHÉP", [
            ["Modulus n", `<code>${escapeHtml(d.n)}</code> (${d.bits} bit)`],
            ["Thừa số p, q", `p = <code>${escapeHtml(d.p ?? "N/A")}</code>, q = <code>${escapeHtml(d.q ?? "N/A")}</code>`],
            ["Số bí mật giải mã", `<code>${escapeHtml(d.recovered_secret ?? "N/A")}</code> (Khớp ${d.secret_num}: <strong>${d.matched}</strong>)`],
        ], d.success ? "alert" : "ok");
    }
    catch (err) {
        renderError(out, err.message);
    }
    finally {
        btn.disabled = false;
    }
});
// ---------------------------------------------------------------------------
// 4. Phòng thủ RSA-OAEP
// ---------------------------------------------------------------------------
getEl("form-oaep").addEventListener("submit", async (e) => {
    e.preventDefault();
    const out = getEl("out-oaep");
    const btn = e.currentTarget.querySelector("button");
    btn.disabled = true;
    try {
        const d = await postJson("/api/defense/oaep", {
            plaintext: getEl("oaep-msg").value,
            bits: Number(getEl("oaep-bits").value),
            tamper: getEl("oaep-tamper").checked,
        });
        renderResult(out, "PHÒNG THỦ RSA-OAEP HOẠT ĐỘNG ĐÚNG CHUẨN", [
            [
                "Tính ngẫu nhiên",
                `${d.ciphertexts_different ? "<strong>2 lần mã hóa sinh 2 bản mã khác nhau</strong>" : "Trùng nhau"}<br/>Lần 1: <code>${escapeHtml(d.ct1_preview)}</code><br/>Lần 2: <code>${escapeHtml(d.ct2_preview)}</code>`,
            ],
            ["Giải mã hợp lệ", `<code>${escapeHtml(d.decrypted)}</code> (${d.decrypted_ok ? "Khớp 100%" : "Lỗi"})`],
            ["Chặn tấn công e = 3", d.small_e_blocked ? "<strong>ĐÃ CHẶN THÀNH CÔNG</strong>" : "Bị lọt"],
            ["Kiểm tra sửa 1 byte", `${d.tamper_rejected ? "<strong>PHÁT HIỆN &amp; TỪ CHỐI</strong>" : "Chưa bật"} — ${escapeHtml(d.tamper_message)}`],
        ]);
    }
    catch (err) {
        renderError(out, err.message);
    }
    finally {
        btn.disabled = false;
    }
});
// ---------------------------------------------------------------------------
// 5. Benchmark & 27 Unit Tests
// ---------------------------------------------------------------------------
async function loadBenchmarkData() {
    const tbody = document.querySelector("#bench-table tbody");
    const chartWrap = getEl("bench-chart-wrap");
    try {
        const res = await fetch("/api/benchmark/data");
        const data = (await res.json());
        if (data.has_chart) {
            chartWrap.innerHTML = `<img src="${data.chart_url}?t=${Date.now()}" alt="Biểu đồ thời gian phân tích thừa số 32-128 bit" />`;
        }
        else {
            chartWrap.innerHTML = `<p class="hint">Chưa có ảnh biểu đồ. Hãy chạy <code>python main.py</code>.</p>`;
        }
        tbody.innerHTML = data.rows
            .map((r) => `
        <tr>
          <td><strong>${escapeHtml(r.key_bits)}</strong></td>
          <td>${escapeHtml(r.succeeded)}/${escapeHtml(r.trials)}</td>
          <td>${escapeHtml(r.avg_seconds || "-")}</td>
          <td>${escapeHtml(r.min_seconds || "-")}</td>
          <td>${escapeHtml(r.max_seconds || "-")}</td>
          <td class="${r.status === "OK" ? "status-ok" : "status-alert"}">${escapeHtml(r.status)}</td>
          <td><code>${escapeHtml(r.algorithm)}</code></td>
        </tr>`)
            .join("");
    }
    catch (err) {
        tbody.innerHTML = `<tr><td colspan="7">Lỗi tải dữ liệu: ${escapeHtml(err.message)}</td></tr>`;
    }
}
getEl("btn-reload-bench").addEventListener("click", () => {
    void loadBenchmarkData();
});
getEl("btn-run-tests").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    const out = getEl("out-tests");
    btn.disabled = true;
    try {
        const d = await postJson("/api/tests/run", {});
        const skipStr = d.skipped ? ` (${d.skipped} SKIP)` : "";
        const rowsHtml = d.cases
            .map((c) => `
        <tr>
          <td><code>${escapeHtml(c.name)}</code></td>
          <td>${escapeHtml(c.doc)}</td>
          <td class="${c.status === "PASS" ? "status-ok" : "status-alert"}">${c.status}</td>
        </tr>`)
            .join("");
        const tableHtml = `
      <div class="table-wrap" style="margin-top:8px;">
        <table>
          <thead><tr><th>Hàm test</th><th>Mô tả</th><th>Kết quả</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>`;
        renderResult(out, `${d.passed}/${d.total} TEST CASES PASS${skipStr} (${d.elapsed_seconds}s)`, [["Trạng thái tổng", d.failed === 0 ? "Đạt 100% ca kiểm thử thực thi" : `Có ${d.failed} ca lỗi`]], d.failed === 0 ? "ok" : "alert", tableHtml);
    }
    catch (err) {
        renderError(out, err.message);
    }
    finally {
        btn.disabled = false;
    }
});
void loadBenchmarkData();
