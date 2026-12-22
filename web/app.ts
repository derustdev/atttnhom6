/**
 * Tệp: web/app.ts
 * Tác giả: Lê Dương Hoàng Hải - 3120224042 (@hai2k6it) - TV6, Nhóm 06 (ĐT08)
 * Mô tả:
 *   Điều khiển bàn thực nghiệm RSA bằng TypeScript:
 *   - Điều hướng ARIA Tabs hỗ trợ phím mũi tên & lưu trạng thái trên URL hash
 *   - Hiển thị đầy đủ khóa/bản mã lớn qua <details> (không làm mất dữ liệu cắt gọn)
 *   - Trạng thái đang chạy rõ ràng trên nút bấm, phân biệt PASS / SKIP / FAIL bằng chữ + màu
 */

interface RSADemoResponse {
  bits: number;
  e: number;
  n_preview: string;
  n_full?: string;
  plaintext: string;
  ciphertext_hex: string;
  ciphertext_full_hex?: string;
  decrypted: string;
  verified: boolean;
  elapsed_ms: number;
  warning: string;
}

interface ModExpStep {
  step: number;
  bit: number | null;
  result_after: number;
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
  ct1_full_hex?: string;
  ct2_full_hex?: string;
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

function formatHexExpand(preview: string, fullValue?: string, label = "Xem toàn bộ giá trị hex"): string {
  const safePreview = `<code>${escapeHtml(preview)}</code>`;
  if (!fullValue || fullValue.length <= preview.length) {
    return safePreview;
  }
  return `
    ${safePreview}
    <details class="hex-expand">
      <summary>${escapeHtml(label)} (${fullValue.length} ký tự)</summary>
      <pre>${escapeHtml(fullValue)}</pre>
    </details>
  `;
}

async function withBusyButton<T>(btn: HTMLButtonElement | null, task: () => Promise<T>): Promise<T> {
  if (!btn) return task();
  const originalText = btn.textContent || "";
  const busyText = btn.dataset.busyText || "Đang xử lý...";
  btn.disabled = true;
  btn.textContent = busyText;
  try {
    return await task();
  } finally {
    btn.disabled = false;
    btn.textContent = originalText;
  }
}

async function postJson<TResponse>(url: string, payload: Record<string, unknown>): Promise<TResponse> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = (await res.json()) as TResponse & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `Yêu cầu thất bại (HTTP ${res.status}).`);
  }
  return data;
}

function attachCopyButton(container: HTMLElement): void {
  const copyBtn = container.querySelector<HTMLButtonElement>(".btn-copy");
  if (!copyBtn) return;

  copyBtn.addEventListener("click", async () => {
    const clone = container.cloneNode(true) as HTMLElement;
    clone.querySelectorAll(".btn-copy, summary").forEach((n) => n.remove());
    const plainText = (clone.innerText || clone.textContent || "").trim();
    try {
      await navigator.clipboard.writeText(plainText);
      copyBtn.textContent = "Đã chép";
      setTimeout(() => {
        copyBtn.textContent = "Sao chép kết quả";
      }, 1400);
    } catch {
      copyBtn.textContent = "Trình duyệt chặn chép";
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

  const prefix = state === "alert" ? "[CẢNH BÁO] " : "[ĐẠT] ";
  const statusCls = state === "alert" ? "status-alert" : "status-ok";
  const rowsHtml = rows
    .map(([label, val]) => `<tr><th scope="row">${escapeHtml(label)}</th><td>${val}</td></tr>`)
    .join("");

  el.innerHTML = `
    <div class="result-bar">
      <span class="${statusCls}">${escapeHtml(prefix + title)}</span>
      <button type="button" class="btn-copy">Sao chép kết quả</button>
    </div>
    <table class="kv-table"><tbody>${rowsHtml}</tbody></table>
    ${extraHtml}
  `;
  attachCopyButton(el);
}

function renderError(el: HTMLElement, message: string): void {
  renderResult(
    el,
    "Không thể thực hiện yêu cầu",
    [["Nguyên nhân & cách sửa", escapeHtml(message)]],
    "alert"
  );
}

// ---------------------------------------------------------------------------
// ARIA Tabs + Phím mũi tên + Đồng bộ URL Hash (F5 / Back giữ nguyên tab)
// ---------------------------------------------------------------------------
const tabButtons = Array.from(document.querySelectorAll<HTMLButtonElement>(".tab-btn"));
const tabPanels = Array.from(document.querySelectorAll<HTMLElement>(".tab-panel"));

function activateTab(targetBtn: HTMLButtonElement, updateHash = true, moveFocus = false): void {
  const targetId = targetBtn.dataset.tab;
  if (!targetId) return;

  tabButtons.forEach((btn) => {
    const isCurrent = btn === targetBtn;
    btn.classList.toggle("active", isCurrent);
    btn.setAttribute("aria-selected", isCurrent ? "true" : "false");
    btn.tabIndex = isCurrent ? 0 : -1;
  });

  tabPanels.forEach((panel) => {
    const isMatch = panel.id === targetId;
    panel.classList.toggle("active", isMatch);
    panel.hidden = !isMatch;
  });

  if (moveFocus) {
    targetBtn.focus();
  }

  if (updateHash && targetBtn.dataset.hash) {
    history.replaceState(null, "", `#${targetBtn.dataset.hash}`);
  }

  if (targetId === "panel-bench") {
    void loadBenchmarkData();
  }
}

tabButtons.forEach((btn, idx) => {
  btn.addEventListener("click", () => activateTab(btn, true, false));
  btn.addEventListener("keydown", (ev) => {
    let nextIdx = -1;
    if (ev.key === "ArrowRight") nextIdx = (idx + 1) % tabButtons.length;
    else if (ev.key === "ArrowLeft") nextIdx = (idx - 1 + tabButtons.length) % tabButtons.length;
    else if (ev.key === "Home") nextIdx = 0;
    else if (ev.key === "End") nextIdx = tabButtons.length - 1;

    if (nextIdx !== -1) {
      ev.preventDefault();
      activateTab(tabButtons[nextIdx], true, true);
    }
  });
});

function syncTabFromHash(): void {
  const hash = window.location.hash.replace(/^#/, "");
  if (!hash) return;
  const matched = tabButtons.find((b) => b.dataset.hash === hash);
  if (matched) {
    activateTab(matched, false, false);
  }
}
window.addEventListener("hashchange", syncTabFromHash);
syncTabFromHash();

// ---------------------------------------------------------------------------
// Dải đánh giá độ an toàn tham số trực tiếp (Signature riêng của ĐT08)
// ---------------------------------------------------------------------------
const rsaBitsEl = getEl<HTMLSelectElement>("rsa-bits");
const rsaEEl = getEl<HTMLInputElement>("rsa-e");
const paramMeterEl = getEl("rsa-param-meter");

function updateParamMeter(): void {
  const bits = Number(rsaBitsEl.value);
  const e = Number(rsaEEl.value);
  paramMeterEl.classList.remove("meter-weak", "meter-safe");

  if (e === 3) {
    paramMeterEl.classList.add("meter-weak");
    paramMeterEl.textContent = `Cảnh báo tham số (${bits} bit, e = 3): Textbook RSA không đệm sẽ bị lộ bản rõ ngắn ngay bằng phép lấy căn bậc 3.`;
  } else if (bits < 1024) {
    paramMeterEl.classList.add("meter-weak");
    paramMeterEl.textContent = `Đánh giá tham số (${bits} bit, e = ${e}): Khóa dưới 1024 bit — chỉ dùng để demo tốc độ, không an toàn trước phân tích thừa số.`;
  } else if (bits >= 2048 && e >= 65537) {
    paramMeterEl.classList.add("meter-safe");
    paramMeterEl.textContent = `Đánh giá tham số (${bits} bit, e = ${e}): Kích thước khóa đạt khuyến nghị; cần kết hợp thêm RSA-OAEP ở mục 4 để bảo vệ thực tế.`;
  } else {
    paramMeterEl.textContent = `Đánh giá tham số (${bits} bit, e = ${e}): Chế độ Textbook RSA nguyên bản (không có đệm ngẫu nhiên OAEP).`;
  }
}
rsaBitsEl.addEventListener("change", updateParamMeter);
rsaEEl.addEventListener("input", updateParamMeter);
updateParamMeter();

// ---------------------------------------------------------------------------
// 1.1 RSA Demo
// ---------------------------------------------------------------------------
getEl<HTMLFormElement>("form-rsa-demo").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = getEl("out-rsa-demo");
  const btn = (e.currentTarget as HTMLFormElement).querySelector<HTMLButtonElement>("button");
  await withBusyButton(btn, async () => {
    try {
      const d = await postJson<RSADemoResponse>("/api/rsa/demo", {
        bits: Number(rsaBitsEl.value),
        e: Number(rsaEEl.value),
        plaintext: getEl<HTMLInputElement>("rsa-msg").value,
      });
      const rows: KeyValueRow[] = [
        ["Khóa công khai", `<code>${d.bits} bit</code>, e = <code>${d.e}</code> (thời gian ${d.elapsed_ms} ms)`],
        ["Modulus n", formatHexExpand(d.n_preview, d.n_full, "Mở xem toàn bộ modulus n")],
        ["Bản mã (hex)", formatHexExpand(d.ciphertext_hex, d.ciphertext_full_hex, "Mở xem toàn bộ bản mã")],
        ["Giải mã thu được", `<code>${escapeHtml(d.decrypted)}</code>`],
      ];
      if (d.warning) {
        rows.push(["Lưu ý an toàn", escapeHtml(d.warning)]);
      }
      renderResult(out, d.verified ? "Mã hóa & giải mã khớp bản rõ" : "Giải mã sai lệch", rows, "ok");
    } catch (err) {
      renderError(out, (err as Error).message);
    }
  });
});

// ---------------------------------------------------------------------------
// 1.2 Ví dụ tính tay
// ---------------------------------------------------------------------------
getEl<HTMLFormElement>("form-hand").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = getEl("out-hand");
  const btn = (e.currentTarget as HTMLFormElement).querySelector<HTMLButtonElement>("button");
  await withBusyButton(btn, async () => {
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

      renderResult(out, d.verified ? "Ví dụ tính tay khớp kết quả giải mã" : "Sai lệch kết quả", [
        ["n và φ(n)", `n = ${d.p} × ${d.q} = <code>${d.n}</code>; φ(n) = <code>${d.phi}</code>`],
        ["Khóa bí mật d", `d = ${d.e}⁻¹ mod ${d.phi} = <code>${d.d}</code> (${d.gcd_steps_count} bước chia Euclid)`],
        ["Mã hóa c", `${d.m}<sup>${d.e}</sup> mod ${d.n} = <code>${d.c}</code>`],
        ["Vết nhân bình phương", `<code>${escapeHtml(traceStr)}</code>`],
        ["Giải mã m'", `${d.c}<sup>${d.d}</sup> mod ${d.n} = <code>${d.m_decrypted}</code>`],
      ]);
    } catch (err) {
      renderError(out, (err as Error).message);
    }
  });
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
  const btn = (e.currentTarget as HTMLFormElement).querySelector<HTMLButtonElement>("button");
  const algo = traceAlgoSelect.value;
  await withBusyButton(btn, async () => {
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
        const head = cols.map((c) => `<th scope="col">${escapeHtml(c)}</th>`).join("");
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
        `Đã trích xuất ${d.steps.length} bước thực thi`,
        [["Kết luận", `<code>${escapeHtml(d.summary)}</code>`]],
        "ok",
        tableHtml
      );
    } catch (err) {
      renderError(out, (err as Error).message);
    }
  });
});

// ---------------------------------------------------------------------------
// 3. Ba tấn công Textbook RSA
// ---------------------------------------------------------------------------
getEl<HTMLFormElement>("form-small-e").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = getEl("out-small-e");
  const btn = (e.currentTarget as HTMLFormElement).querySelector<HTMLButtonElement>("button");
  await withBusyButton(btn, async () => {
    try {
      const d = await postJson<SmallEResponse>("/api/attack/small-e", {
        mode: getEl<HTMLSelectElement>("se-mode").value,
        plaintext: getEl<HTMLInputElement>("se-msg").value,
        bits: 512,
      });
      renderResult(
        out,
        d.success ? "Tấn công thành công — bản rõ đã bị khôi phục" : "Không khôi phục được bản rõ",
        [
          ["Phương pháp", escapeHtml(d.mode)],
          ["Bản rõ ban đầu", `<code>${escapeHtml(d.plaintext)}</code>`],
          ["Bản rõ thu được", `<code>${escapeHtml(d.recovered_text ?? "Không có")}</code>`],
          ["Giải thích", escapeHtml(d.detail)],
        ],
        d.success ? "alert" : "ok"
      );
    } catch (err) {
      renderError(out, (err as Error).message);
    }
  });
});

getEl<HTMLFormElement>("form-common-mod").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = getEl("out-common-mod");
  const btn = (e.currentTarget as HTMLFormElement).querySelector<HTMLButtonElement>("button");
  await withBusyButton(btn, async () => {
    try {
      const d = await postJson<CommonModResponse>("/api/attack/common-mod", {
        e1: Number(getEl<HTMLInputElement>("cm-e1").value),
        e2: Number(getEl<HTMLInputElement>("cm-e2").value),
        plaintext: getEl<HTMLInputElement>("cm-msg").value,
        bits: 512,
      });
      renderResult(
        out,
        d.success ? "Tấn công thành công — lộ bản rõ không cần khóa d" : "Tấn công thất bại",
        [
          ["Hệ số Bézout", `s₁ = <code>${d.s1}</code>, s₂ = <code>${d.s2}</code>`],
          ["Bản rõ ban đầu", `<code>${escapeHtml(d.plaintext)}</code>`],
          ["Bản rõ thu được", `<code>${escapeHtml(d.recovered_text ?? "Không có")}</code>`],
          ["Giải thích", escapeHtml(d.detail)],
        ],
        d.success ? "alert" : "ok"
      );
    } catch (err) {
      renderError(out, (err as Error).message);
    }
  });
});

getEl<HTMLFormElement>("form-factoring").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = getEl("out-factoring");
  const btn = (e.currentTarget as HTMLFormElement).querySelector<HTMLButtonElement>("button");
  await withBusyButton(btn, async () => {
    try {
      const d = await postJson<FactoringResponse>("/api/attack/factoring", {
        bits: Number(getEl<HTMLInputElement>("fac-bits").value),
        method: getEl<HTMLSelectElement>("fac-method").value,
        secret_num: Number(getEl<HTMLInputElement>("fac-secret").value),
      });
      renderResult(
        out,
        d.success ? `Phân tích xong khóa ${d.bits} bit trong ${d.elapsed_ms} ms` : "Vượt ngưỡng thời gian 5 giây",
        [
          ["Modulus n", `<code>${escapeHtml(d.n)}</code>`],
          ["Hai thừa số nguyên tố", `p = <code>${escapeHtml(d.p ?? "N/A")}</code>, q = <code>${escapeHtml(d.q ?? "N/A")}</code>`],
          ["Giải mã số bí mật", `<code>${escapeHtml(d.recovered_secret ?? "N/A")}</code> (đối chiếu với ${d.secret_num}: <strong>${d.matched ? "Khớp" : "Không khớp"}</strong>)`],
        ],
        d.success ? "alert" : "ok"
      );
    } catch (err) {
      renderError(out, (err as Error).message);
    }
  });
});

// ---------------------------------------------------------------------------
// 4. Phòng thủ RSA-OAEP
// ---------------------------------------------------------------------------
getEl<HTMLFormElement>("form-oaep").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = getEl("out-oaep");
  const btn = (e.currentTarget as HTMLFormElement).querySelector<HTMLButtonElement>("button");
  await withBusyButton(btn, async () => {
    try {
      const d = await postJson<OAEPResponse>("/api/defense/oaep", {
        plaintext: getEl<HTMLInputElement>("oaep-msg").value,
        bits: Number(getEl<HTMLSelectElement>("oaep-bits").value),
        tamper: getEl<HTMLInputElement>("oaep-tamper").checked,
      });
      renderResult(out, "RSA-OAEP chặn tấn công và bảo vệ toàn vẹn padding", [
        [
          "Mã hóa ngẫu nhiên (IND-CPA)",
          `${d.ciphertexts_different ? "<strong>2 lần mã hóa tạo 2 bản mã khác nhau</strong>" : "Trùng nhau"}<br/>Lần 1: ${formatHexExpand(d.ct1_preview, d.ct1_full_hex, "Xem toàn bộ bản mã lần 1")}<br/>Lần 2: ${formatHexExpand(d.ct2_preview, d.ct2_full_hex, "Xem toàn bộ bản mã lần 2")}`,
        ],
        ["Giải mã hợp lệ", `<code>${escapeHtml(d.decrypted)}</code> (${d.decrypted_ok ? "Khớp 100%" : "Sai lệch"})`],
        ["Thử tấn công e = 3", d.small_e_blocked ? "<strong>Đã chặn hoàn toàn</strong>" : "Bị lọt"],
        ["Thử lật 1 bit bản mã", `${d.tamper_rejected ? "<strong>Đã phát hiện &amp; từ chối giải mã</strong>" : "Chưa bật thử nghiệm"} — ${escapeHtml(d.tamper_message)}`],
      ]);
    } catch (err) {
      renderError(out, (err as Error).message);
    }
  });
});

// ---------------------------------------------------------------------------
// 5. Benchmark & 27 Unit Tests
// ---------------------------------------------------------------------------
async function loadBenchmarkData(): Promise<void> {
  const tbody = document.querySelector<HTMLTableSectionElement>("#bench-table tbody")!;
  const chartWrap = getEl("bench-chart-wrap");
  tbody.innerHTML = `<tr><td colspan="7">Đang tải số liệu từ evidence/benchmark_results.csv...</td></tr>`;
  try {
    const res = await fetch("/api/benchmark/data");
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const data = (await res.json()) as BenchmarkDataResponse;
    if (data.has_chart) {
      chartWrap.innerHTML = `<img src="${data.chart_url}?t=${Date.now()}" alt="Biểu đồ thời gian phân tích thừa số khóa RSA từ 32 đến 128 bit theo thang tuyến tính và logarit" />`;
    } else {
      chartWrap.innerHTML = `<p class="hint">Chưa có tệp biểu đồ. Hãy chạy lệnh <code>python main.py</code> để sinh minh chứng.</p>`;
    }

    if (data.rows.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7">Chưa có dữ liệu CSV trong <code>evidence/benchmark_results.csv</code>. Hãy chạy <code>python main.py</code>.</td></tr>`;
      return;
    }

    tbody.innerHTML = data.rows
      .map((r) => {
        const statusCls =
          r.status === "OK" ? "status-ok" : r.status.startsWith("PARTIAL") ? "status-skip" : "status-alert";
        return `
        <tr>
          <td><strong>${escapeHtml(r.key_bits)}</strong></td>
          <td>${escapeHtml(r.succeeded)}/${escapeHtml(r.trials)}</td>
          <td class="num-col">${escapeHtml(r.avg_seconds || "—")}</td>
          <td class="num-col">${escapeHtml(r.min_seconds || "—")}</td>
          <td class="num-col">${escapeHtml(r.max_seconds || "—")}</td>
          <td class="${statusCls}">${escapeHtml(r.status)}</td>
          <td><code>${escapeHtml(r.algorithm)}</code></td>
        </tr>`;
      })
      .join("");
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="7">Không đọc được bảng benchmark (${escapeHtml((err as Error).message)}). Hãy kiểm tra <code>python server.py</code> còn đang chạy không.</td></tr>`;
  }
}

getEl<HTMLButtonElement>("btn-reload-bench").addEventListener("click", async (e) => {
  const btn = e.currentTarget as HTMLButtonElement;
  await withBusyButton(btn, loadBenchmarkData);
});

getEl<HTMLButtonElement>("btn-run-tests").addEventListener("click", async (e) => {
  const btn = e.currentTarget as HTMLButtonElement;
  const out = getEl("out-tests");
  await withBusyButton(btn, async () => {
    try {
      const d = await postJson<TestSuiteResponse>("/api/tests/run", {});
      const skipStr = d.skipped ? `, ${d.skipped} SKIP` : "";
      const rowsHtml = d.cases
        .map((c) => {
          const cls =
            c.status === "PASS" ? "status-ok" : c.status === "SKIP" ? "status-skip" : "status-alert";
          return `
          <tr>
            <td><code>${escapeHtml(c.name)}</code></td>
            <td>${escapeHtml(c.doc)}</td>
            <td class="${cls}">[${c.status}]</td>
          </tr>`;
        })
        .join("");

      const tableHtml = `
        <div class="table-wrap" style="margin-top:8px;">
          <table>
            <thead><tr><th scope="col">Hàm kiểm thử</th><th scope="col">Mô tả</th><th scope="col">Trạng thái</th></tr></thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>`;

      renderResult(
        out,
        `${d.passed}/${d.total} PASS${skipStr} trong ${d.elapsed_seconds}s`,
        [["Kết luận", d.failed === 0 ? "Không có ca kiểm thử nào thất bại" : `Phát hiện ${d.failed} ca kiểm thử lỗi`]],
        d.failed === 0 ? "ok" : "alert",
        tableHtml
      );
    } catch (err) {
      renderError(out, (err as Error).message);
    }
  });
});

void loadBenchmarkData();
