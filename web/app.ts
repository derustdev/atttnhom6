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

interface RSADemoResponse {
  bits: number;
  e: number;
  n_preview: string;
  plaintext: string;
  ciphertext_hex: string;
  decrypted: string;
  verified: boolean;
  elapsed_ms: number;
  warning: string;
}

interface ModExpStep {
  step: number;
  bit: number | null;
  exponent_before: number;
  base_before: number;
  result_before: number;
  result_after: number;
  base_after: number;
  note: string;
}

interface HandExampleResponse {
  p: number;
  q: number;
  n: number;
  phi: number;
  e: number;
  d: number;
  m: number;
  c: number;
  m_decrypted: number;
  verified: boolean;
  enc_steps_count: number;
  gcd_steps_count: number;
  enc_steps: ModExpStep[];
}

interface TraceResponse {
  algo: "mod_exp" | "extended_gcd" | "miller_rabin";
  summary: string;
  steps: Array<Record<string, unknown>>;
}

interface SmallEResponse {
  mode: string;
  bits: number;
  plaintext: string;
  success: boolean;
  recovered_text: string | null;
  detail: string;
}

interface CommonModResponse {
  bits: number;
  e1: number;
  e2: number;
  s1: number;
  s2: number;
  plaintext: string;
  success: boolean;
  recovered_text: string | null;
  detail: string;
}

interface FactoringResponse {
  bits: number;
  method: string;
  n: string;
  secret_num: number;
  success: boolean;
  elapsed_ms: number;
  p: string | null;
  q: string | null;
  recovered_secret: number | null;
  matched: boolean;
}

interface OAEPResponse {
  bits: number;
  plaintext: string;
  ct1_preview: string;
  ct2_preview: string;
  ciphertexts_different: boolean;
  decrypted: string;
  decrypted_ok: boolean;
  small_e_blocked: boolean;
  tamper_rejected: boolean;
  tamper_message: string;
}

interface BenchmarkRowData {
  key_bits: string;
  trials: string;
  succeeded: string;
  avg_seconds: string;
  min_seconds: string;
  max_seconds: string;
  status: string;
  algorithm: string;
}

interface BenchmarkDataResponse {
  rows: BenchmarkRowData[];
  has_chart: boolean;
  chart_url: string;
}

interface TestCaseItem {
  name: string;
  doc: string;
  status: "PASS" | "SKIP" | "FAIL" | "ERROR";
}

interface TestSuiteResponse {
  total: number;
  passed: number;
  skipped: number;
  failed: number;
  elapsed_seconds: number;
  cases: TestCaseItem[];
}

type PanelState = "ok" | "alert";
type KeyValueRow = [string, string];

function escapeHtml(input: unknown): string {
  return String(input ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function getEl<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) {
    throw new Error(`Không tìm thấy phần tử #${id}`);
  }
  return el as T;
}

async function postJson<TResponse>(url: string, payload: Record<string, unknown>): Promise<TResponse> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = (await res.json()) as TResponse & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `Lỗi HTTP ${res.status}`);
  }
  return data;
}

function attachCopyButton(container: HTMLElement): void {
  const copyBtn = container.querySelector<HTMLButtonElement>(".btn-copy");
  if (!copyBtn) return;

  copyBtn.addEventListener("click", async () => {
    const plainText = container.innerText.replace(/Sao chép|Đã chép!/g, "").trim();
    try {
      await navigator.clipboard.writeText(plainText);
      copyBtn.textContent = "Đã chép!";
      setTimeout(() => {
        copyBtn.textContent = "Sao chép";
      }, 1400);
    } catch {
      copyBtn.textContent = "Không hỗ trợ";
    }
  });
}

function renderResult(
  el: HTMLElement,
  title: string,
  rows: KeyValueRow[],
  state: PanelState = "ok",
  extraHtml = ""
): void {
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

function renderError(el: HTMLElement, message: string): void {
  renderResult(el, "LỖI ĐẦU VÀO", [["Chi tiết", escapeHtml(message)]], "alert");
}

// ---------------------------------------------------------------------------
// Điều hướng 5 Tab
// ---------------------------------------------------------------------------
document.querySelectorAll<HTMLButtonElement>(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const targetId = btn.dataset.tab;
    if (!targetId) return;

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
getEl<HTMLFormElement>("form-rsa-demo").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = getEl("out-rsa-demo");
  const btn = (e.currentTarget as HTMLFormElement).querySelector("button")!;
  btn.disabled = true;
  try {
    const d = await postJson<RSADemoResponse>("/api/rsa/demo", {
      bits: Number(getEl<HTMLSelectElement>("rsa-bits").value),
      e: Number(getEl<HTMLInputElement>("rsa-e").value),
      plaintext: getEl<HTMLInputElement>("rsa-msg").value,
    });
    const rows: KeyValueRow[] = [
      ["Khóa công khai", `<code>${d.bits} bit</code>, e = <code>${d.e}</code> (${d.elapsed_ms} ms)`],
      ["Modulus n", `<code>${escapeHtml(d.n_preview)}</code>`],
      ["Bản mã (hex)", `<code>${escapeHtml(d.ciphertext_hex)}</code>`],
      ["Giải mã", `<code>${escapeHtml(d.decrypted)}</code>`],
    ];
    if (d.warning) {
      rows.push(["Lưu ý tham số", escapeHtml(d.warning)]);
    }
    renderResult(out, d.verified ? "MÃ HÓA & GIẢI MÃ KHỚP 100%" : "SAI LỆCH", rows, "ok");
  } catch (err) {
    renderError(out, (err as Error).message);
  } finally {
    btn.disabled = false;
  }
});

// ---------------------------------------------------------------------------
// 1.2 Ví dụ tính tay
// ---------------------------------------------------------------------------
getEl<HTMLFormElement>("form-hand").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = getEl("out-hand");
  try {
    const d = await postJson<HandExampleResponse>("/api/rsa/hand-example", {
      p: Number(getEl<HTMLInputElement>("hand-p").value),
      q: Number(getEl<HTMLInputElement>("hand-q").value),
      e: Number(getEl<HTMLInputElement>("hand-e").value),
      m: Number(getEl<HTMLInputElement>("hand-m").value),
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
  } catch (err) {
    renderError(out, (err as Error).message);
  }
});

// ---------------------------------------------------------------------------
// 2. Xem từng bước thuật toán (/api/rsa/trace)
// ---------------------------------------------------------------------------
const traceAlgoSelect = getEl<HTMLSelectElement>("trace-algo");
function updateTraceInputs(): void {
  const algo = traceAlgoSelect.value;
  const wrapA = getEl("wrap-trace-a");
  const wrapB = getEl("wrap-trace-b");
  const wrapN = getEl("wrap-trace-n");
  const inA = getEl<HTMLInputElement>("trace-a");
  const inB = getEl<HTMLInputElement>("trace-b");
  const inN = getEl<HTMLInputElement>("trace-n");

  if (algo === "mod_exp") {
    wrapA.style.display = "flex";
    wrapB.style.display = "flex";
    wrapN.style.display = "flex";
    inA.value = "3";
    inB.value = "13";
    inN.value = "17";
  } else if (algo === "extended_gcd") {
    wrapA.style.display = "flex";
    wrapB.style.display = "flex";
    wrapN.style.display = "none";
    inA.value = "17";
    inB.value = "3120";
  } else {
    wrapA.style.display = "none";
    wrapB.style.display = "none";
    wrapN.style.display = "flex";
    inN.value = "561";
  }
}
traceAlgoSelect.addEventListener("change", updateTraceInputs);

getEl<HTMLFormElement>("form-trace").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = getEl("out-trace");
  const algo = traceAlgoSelect.value;
  try {
    const d = await postJson<TraceResponse>("/api/rsa/trace", {
      algo,
      a: Number(getEl<HTMLInputElement>("trace-a").value),
      b: Number(getEl<HTMLInputElement>("trace-b").value),
      n: Number(getEl<HTMLInputElement>("trace-n").value),
    });

    let tableHtml = "";
    if (d.steps.length > 0) {
      const cols = Object.keys(d.steps[0]);
      const head = cols.map((c) => `<th>${escapeHtml(c)}</th>`).join("");
      const body = d.steps
        .map((row) => {
          const cells = cols
            .map((c) => {
              const val = Array.isArray(row[c]) ? (row[c] as unknown[]).join(", ") : row[c];
              return `<td><code>${escapeHtml(val ?? "-")}</code></td>`;
            })
            .join("");
          return `<tr>${cells}</tr>`;
        })
        .join("");
      tableHtml = `<div class="table-wrap" style="margin-top:10px;"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
    }

    renderResult(
      out,
      "BẢNG VẾT TỪNG BƯỚC THUẬT TOÁN",
      [["Tóm tắt kết quả", `<code>${escapeHtml(d.summary)}</code>`]],
      "ok",
      tableHtml
    );
  } catch (err) {
    renderError(out, (err as Error).message);
  }
});

// ---------------------------------------------------------------------------
// 3. Ba tấn công Textbook RSA
// ---------------------------------------------------------------------------
getEl<HTMLFormElement>("form-small-e").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = getEl("out-small-e");
  const btn = (e.currentTarget as HTMLFormElement).querySelector("button")!;
  btn.disabled = true;
  try {
    const d = await postJson<SmallEResponse>("/api/attack/small-e", {
      mode: getEl<HTMLSelectElement>("se-mode").value,
      plaintext: getEl<HTMLInputElement>("se-msg").value,
      bits: 512,
    });
    renderResult(
      out,
      d.success ? "TẤN CÔNG THÀNH CÔNG (BẢN RÕ BỊ LỘ)" : "KHÔNG PHÁ ĐƯỢC",
      [
        ["Kịch bản", escapeHtml(d.mode)],
        ["Bản rõ gốc", `<code>${escapeHtml(d.plaintext)}</code>`],
        ["Khôi phục được", `<code>${escapeHtml(d.recovered_text ?? "Không có")}</code>`],
        ["Giải thích", escapeHtml(d.detail)],
      ],
      d.success ? "alert" : "ok"
    );
  } catch (err) {
    renderError(out, (err as Error).message);
  } finally {
    btn.disabled = false;
  }
});

getEl<HTMLFormElement>("form-common-mod").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = getEl("out-common-mod");
  const btn = (e.currentTarget as HTMLFormElement).querySelector("button")!;
  btn.disabled = true;
  try {
    const d = await postJson<CommonModResponse>("/api/attack/common-mod", {
      e1: Number(getEl<HTMLInputElement>("cm-e1").value),
      e2: Number(getEl<HTMLInputElement>("cm-e2").value),
      plaintext: getEl<HTMLInputElement>("cm-msg").value,
      bits: 512,
    });
    renderResult(
      out,
      d.success ? "TẤN CÔNG THÀNH CÔNG (KHÔNG CẦN KHÓA d)" : "THẤT BẠI",
      [
        ["Hệ số Bézout", `s₁ = <code>${d.s1}</code>, s₂ = <code>${d.s2}</code>`],
        ["Bản rõ gốc", `<code>${escapeHtml(d.plaintext)}</code>`],
        ["Khôi phục được", `<code>${escapeHtml(d.recovered_text ?? "Không có")}</code>`],
        ["Giải thích", escapeHtml(d.detail)],
      ],
      d.success ? "alert" : "ok"
    );
  } catch (err) {
    renderError(out, (err as Error).message);
  } finally {
    btn.disabled = false;
  }
});

getEl<HTMLFormElement>("form-factoring").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = getEl("out-factoring");
  const btn = (e.currentTarget as HTMLFormElement).querySelector("button")!;
  btn.disabled = true;
  try {
    const d = await postJson<FactoringResponse>("/api/attack/factoring", {
      bits: Number(getEl<HTMLInputElement>("fac-bits").value),
      method: getEl<HTMLSelectElement>("fac-method").value,
      secret_num: Number(getEl<HTMLInputElement>("fac-secret").value),
    });
    renderResult(
      out,
      d.success ? `PHÁ KHÓA THÀNH CÔNG TRONG ${d.elapsed_ms} MS` : "VƯỢT THỜI GIAN CHO PHÉP",
      [
        ["Modulus n", `<code>${escapeHtml(d.n)}</code> (${d.bits} bit)`],
        ["Thừa số p, q", `p = <code>${escapeHtml(d.p ?? "N/A")}</code>, q = <code>${escapeHtml(d.q ?? "N/A")}</code>`],
        ["Số bí mật giải mã", `<code>${escapeHtml(d.recovered_secret ?? "N/A")}</code> (Khớp ${d.secret_num}: <strong>${d.matched}</strong>)`],
      ],
      d.success ? "alert" : "ok"
    );
  } catch (err) {
    renderError(out, (err as Error).message);
  } finally {
    btn.disabled = false;
  }
});

// ---------------------------------------------------------------------------
// 4. Phòng thủ RSA-OAEP
// ---------------------------------------------------------------------------
getEl<HTMLFormElement>("form-oaep").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = getEl("out-oaep");
  const btn = (e.currentTarget as HTMLFormElement).querySelector("button")!;
  btn.disabled = true;
  try {
    const d = await postJson<OAEPResponse>("/api/defense/oaep", {
      plaintext: getEl<HTMLInputElement>("oaep-msg").value,
      bits: Number(getEl<HTMLSelectElement>("oaep-bits").value),
      tamper: getEl<HTMLInputElement>("oaep-tamper").checked,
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
  } catch (err) {
    renderError(out, (err as Error).message);
  } finally {
    btn.disabled = false;
  }
});

// ---------------------------------------------------------------------------
// 5. Benchmark & 27 Unit Tests
// ---------------------------------------------------------------------------
async function loadBenchmarkData(): Promise<void> {
  const tbody = document.querySelector<HTMLTableSectionElement>("#bench-table tbody")!;
  const chartWrap = getEl("bench-chart-wrap");
  try {
    const res = await fetch("/api/benchmark/data");
    const data = (await res.json()) as BenchmarkDataResponse;
    if (data.has_chart) {
      chartWrap.innerHTML = `<img src="${data.chart_url}?t=${Date.now()}" alt="Biểu đồ thời gian phân tích thừa số 32-128 bit" />`;
    } else {
      chartWrap.innerHTML = `<p class="hint">Chưa có ảnh biểu đồ. Hãy chạy <code>python main.py</code>.</p>`;
    }
    tbody.innerHTML = data.rows
      .map(
        (r) => `
        <tr>
          <td><strong>${escapeHtml(r.key_bits)}</strong></td>
          <td>${escapeHtml(r.succeeded)}/${escapeHtml(r.trials)}</td>
          <td>${escapeHtml(r.avg_seconds || "-")}</td>
          <td>${escapeHtml(r.min_seconds || "-")}</td>
          <td>${escapeHtml(r.max_seconds || "-")}</td>
          <td class="${r.status === "OK" ? "status-ok" : "status-alert"}">${escapeHtml(r.status)}</td>
          <td><code>${escapeHtml(r.algorithm)}</code></td>
        </tr>`
      )
      .join("");
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="7">Lỗi tải dữ liệu: ${escapeHtml((err as Error).message)}</td></tr>`;
  }
}

getEl<HTMLButtonElement>("btn-reload-bench").addEventListener("click", () => {
  void loadBenchmarkData();
});

getEl<HTMLButtonElement>("btn-run-tests").addEventListener("click", async (e) => {
  const btn = e.currentTarget as HTMLButtonElement;
  const out = getEl("out-tests");
  btn.disabled = true;
  try {
    const d = await postJson<TestSuiteResponse>("/api/tests/run", {});
    const skipStr = d.skipped ? ` (${d.skipped} SKIP)` : "";
    const rowsHtml = d.cases
      .map(
        (c) => `
        <tr>
          <td><code>${escapeHtml(c.name)}</code></td>
          <td>${escapeHtml(c.doc)}</td>
          <td class="${c.status === "PASS" ? "status-ok" : "status-alert"}">${c.status}</td>
        </tr>`
      )
      .join("");

    const tableHtml = `
      <div class="table-wrap" style="margin-top:8px;">
        <table>
          <thead><tr><th>Hàm test</th><th>Mô tả</th><th>Kết quả</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>`;

    renderResult(
      out,
      `${d.passed}/${d.total} TEST CASES PASS${skipStr} (${d.elapsed_seconds}s)`,
      [["Trạng thái tổng", d.failed === 0 ? "Đạt 100% ca kiểm thử thực thi" : `Có ${d.failed} ca lỗi`]],
      d.failed === 0 ? "ok" : "alert",
      tableHtml
    );
  } catch (err) {
    renderError(out, (err as Error).message);
  } finally {
    btn.disabled = false;
  }
});

void loadBenchmarkData();
