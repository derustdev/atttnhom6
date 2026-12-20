/*
 * Tệp: web/app.js
 * Mô tả: Điều khiển giao diện Editorial bất đối xứng, scroll-spy mục lục & gọi API server.py
 */

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function postJson(url, payload) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || `Lỗi HTTP ${res.status}`);
  }
  return data;
}

function renderPanel(el, title, metaRight, rows, state = "ok") {
  el.classList.remove("hidden", "state-ok", "state-alert");
  el.classList.add(state === "alert" ? "state-alert" : "state-ok");

  const statusClass = state === "alert" ? "status-text-alert" : "status-text-ok";
  const rowsHtml = rows
    .map(([k, v]) => `<tr><th>${escapeHtml(k)}</th><td>${v}</td></tr>`)
    .join("");

  el.innerHTML = `
    <div class="result-header">
      <span class="${statusClass}">${escapeHtml(title)}</span>
      <span>${escapeHtml(metaRight || "")}</span>
    </div>
    <table class="kv-table"><tbody>${rowsHtml}</tbody></table>
  `;
}

function renderError(el, message) {
  renderPanel(
    el,
    "LỖI ĐẦU VÀO",
    "400 BAD REQUEST",
    [["Chi tiết", escapeHtml(message)]],
    "alert"
  );
}

// Scroll-spy tự động đánh dấu chương đang đọc trên mục lục cột trái
const tocLinks = document.querySelectorAll(".toc-link");
const chapters = document.querySelectorAll(".chapter");

const observer = new IntersectionObserver(
  (entries) => {
    entries.forEach((entry) => {
      if (entry.isIntersecting) {
        const id = entry.target.id;
        tocLinks.forEach((link) => {
          link.classList.toggle("active", link.dataset.section === id);
        });
      }
    });
  },
  { rootMargin: "-15% 0px -65% 0px", threshold: 0 }
);
chapters.forEach((ch) => observer.observe(ch));

// CHƯƠNG 1.1: RSA Demo
document.getElementById("form-rsa-demo").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = document.getElementById("out-rsa-demo");
  const btn = e.target.querySelector("button");
  btn.disabled = true;
  try {
    const d = await postJson("/api/rsa/demo", {
      bits: Number(document.getElementById("rsa-bits").value),
      e: Number(document.getElementById("rsa-e").value),
      plaintext: document.getElementById("rsa-msg").value,
    });
    const rows = [
      ["Khóa công khai", `<code>${d.bits} bit</code> · e = <code>${d.e}</code>`],
      ["Modulus n", `<code>${escapeHtml(d.n_preview)}</code>`],
      ["Bản mã (hex)", `<code>${escapeHtml(d.ciphertext_hex)}</code>`],
      ["Giải mã thu được", `<code>${escapeHtml(d.decrypted)}</code>`],
    ];
    if (d.warning) {
      rows.push(["Cảnh báo", `<span class="status-text-alert">${escapeHtml(d.warning)}</span>`]);
    }
    renderPanel(
      out,
      d.verified ? "KHỚP BẢN RÕ 100%" : "KHÔNG KHỚP",
      `${d.elapsed_ms} ms`,
      rows,
      d.warning ? "alert" : "ok"
    );
  } catch (err) {
    renderError(out, err.message);
  } finally {
    btn.disabled = false;
  }
});

// CHƯƠNG 1.2: Ví dụ tính tay
document.getElementById("form-hand").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = document.getElementById("out-hand");
  try {
    const d = await postJson("/api/rsa/hand-example", {
      p: Number(document.getElementById("hand-p").value),
      q: Number(document.getElementById("hand-q").value),
      e: Number(document.getElementById("hand-e").value),
      m: Number(document.getElementById("hand-m").value),
    });
    const tracePreview = Array.isArray(d.enc_steps)
      ? d.enc_steps
          .map((s) => `B${s.step}(bit=${s.bit}): kq=${s.result_after}`)
          .join(" → ")
      : "";
    renderPanel(
      out,
      d.verified ? "KIỂM CHỨNG TÍNH TAY KHỚP" : "SAI LỆCH",
      `n = ${d.n}`,
      [
        ["Modulus & φ(n)", `n = ${d.p} × ${d.q} = <code>${d.n}</code> · φ(n) = <code>${d.phi}</code>`],
        ["Khóa bí mật d", `d = ${d.e}⁻¹ mod ${d.phi} = <code>${d.d}</code> (${d.gcd_steps_count || 0} bước Euclid)`],
        ["Mã hóa", `c = ${d.m}<sup>${d.e}</sup> mod ${d.n} = <code>${d.c}</code>`],
        ["Vết Bình phương & Nhân", `<code>${escapeHtml(tracePreview)}</code>`],
        ["Giải mã", `m' = ${d.c}<sup>${d.d}</sup> mod ${d.n} = <code>${d.m_decrypted}</code>`],
      ],
      "ok"
    );
  } catch (err) {
    renderError(out, err.message);
  }
});

// CHƯƠNG 2.1: Small e = 3
document.getElementById("form-small-e").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = document.getElementById("out-small-e");
  const btn = e.target.querySelector("button");
  btn.disabled = true;
  try {
    const d = await postJson("/api/attack/small-e", {
      mode: document.getElementById("se-mode").value,
      plaintext: document.getElementById("se-msg").value,
      bits: 512,
    });
    renderPanel(
      out,
      d.success ? "BỊ PHÁ THÀNH CÔNG" : "KHÔNG PHÁ ĐƯỢC",
      `${d.bits} bit · e = 3`,
      [
        ["Phương pháp", escapeHtml(d.mode)],
        ["Bản rõ gốc", `<code>${escapeHtml(d.plaintext)}</code>`],
        ["Khôi phục được", `<code>${escapeHtml(d.recovered_text ?? "Không có")}</code>`],
        ["Nhận xét", escapeHtml(d.detail)],
      ],
      d.success ? "alert" : "ok"
    );
  } catch (err) {
    renderError(out, err.message);
  } finally {
    btn.disabled = false;
  }
});

// CHƯƠNG 2.2: Common Modulus
document.getElementById("form-common-mod").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = document.getElementById("out-common-mod");
  const btn = e.target.querySelector("button");
  btn.disabled = true;
  try {
    const d = await postJson("/api/attack/common-mod", {
      e1: Number(document.getElementById("cm-e1").value),
      e2: Number(document.getElementById("cm-e2").value),
      plaintext: document.getElementById("cm-msg").value,
      bits: 512,
    });
    renderPanel(
      out,
      d.success ? "BỊ PHÁ KHÔNG CẦN KHÓA d" : "TẤN CÔNG THẤT BẠI",
      `e₁=${d.e1}, e₂=${d.e2}`,
      [
        ["Hệ số Bézout", `s₁ = <code>${d.s1}</code> · s₂ = <code>${d.s2}</code>`],
        ["Bản rõ gốc", `<code>${escapeHtml(d.plaintext)}</code>`],
        ["Khôi phục được", `<code>${escapeHtml(d.recovered_text ?? "Không có")}</code>`],
        ["Nhận xét", escapeHtml(d.detail)],
      ],
      d.success ? "alert" : "ok"
    );
  } catch (err) {
    renderError(out, err.message);
  } finally {
    btn.disabled = false;
  }
});

// CHƯƠNG 3.1: Factoring
document.getElementById("form-factoring").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = document.getElementById("out-factoring");
  const btn = e.target.querySelector("button");
  btn.disabled = true;
  try {
    const d = await postJson("/api/attack/factoring", {
      bits: Number(document.getElementById("fac-bits").value),
      method: document.getElementById("fac-method").value,
      secret_num: Number(document.getElementById("fac-secret").value),
    });
    renderPanel(
      out,
      d.success ? `PHÁ KHÓA TRONG ${d.elapsed_ms} MS` : "VƯỢT NGƯỠNG THỜI GIAN",
      `${d.bits} bit · ${d.method}`,
      [
        ["Modulus n", `<code>${escapeHtml(d.n)}</code>`],
        ["Thừa số tìm được", `p = <code>${escapeHtml(d.p ?? "N/A")}</code> · q = <code>${escapeHtml(d.q ?? "N/A")}</code>`],
        ["Giải mã số bí mật", `<code>${escapeHtml(d.recovered_secret ?? "N/A")}</code> (Khớp gốc ${d.secret_num}: <strong>${d.matched}</strong>)`],
      ],
      d.success ? "alert" : "ok"
    );
  } catch (err) {
    renderError(out, err.message);
  } finally {
    btn.disabled = false;
  }
});

// CHƯƠNG 4.1: Phòng thủ OAEP
document.getElementById("form-oaep").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = document.getElementById("out-oaep");
  const btn = e.target.querySelector("button");
  btn.disabled = true;
  try {
    const d = await postJson("/api/defense/oaep", {
      plaintext: document.getElementById("oaep-msg").value,
      bits: Number(document.getElementById("oaep-bits").value),
      tamper: document.getElementById("oaep-tamper").checked,
    });
    renderPanel(
      out,
      "PHÒNG THỦ RSA-OAEP ĐẠT CHUẨN",
      `${d.bits} bit · SHA-256`,
      [
        [
          "Mã hóa ngẫu nhiên",
          `${d.ciphertexts_different ? "<strong>2 bản mã hoàn toàn khác nhau</strong>" : "Trùng nhau"}<br/>Lần 1: <code>${escapeHtml(d.ct1_preview)}</code><br/>Lần 2: <code>${escapeHtml(d.ct2_preview)}</code>`,
        ],
        ["Giải mã chuẩn", `<code>${escapeHtml(d.decrypted)}</code> (${d.decrypted_ok ? "Khớp 100%" : "Sai"})`],
        ["Chống tấn công e = 3", d.small_e_blocked ? "<strong>ĐÃ CHẶN THÀNH CÔNG</strong>" : "Bị lọt"],
        [
          "Thử sửa 1 byte",
          `${d.tamper_rejected ? '<span class="status-text-ok">PHÁT HIỆN &amp; TỪ CHỐI</span>' : "Chưa bật"} — ${escapeHtml(d.tamper_message)}`,
        ],
      ],
      "ok"
    );
  } catch (err) {
    renderError(out, err.message);
  } finally {
    btn.disabled = false;
  }
});

// CHƯƠNG 5.1: Benchmark
async function loadBenchmarkData() {
  const tbody = document.querySelector("#bench-table tbody");
  const chartWrap = document.getElementById("bench-chart-wrap");
  try {
    const res = await fetch("/api/benchmark/data");
    const data = await res.json();
    if (data.has_chart) {
      chartWrap.innerHTML = `
        <img src="${data.chart_url}?t=${Date.now()}" alt="Biểu đồ thời gian phân tích thừa số 32–128 bit" />
        <figcaption>Hình 5.1 — Thời gian phân tích thừa số theo độ dài khóa 32–128 bit (trục tuyến tính &amp; thang logarit O(2^(b/4))).</figcaption>
      `;
    } else {
      chartWrap.innerHTML = `<figcaption>Chưa có biểu đồ. Chạy <code>python main.py</code> để sinh <code>evidence/factoring_time_chart.png</code>.</figcaption>`;
    }
    tbody.innerHTML = data.rows
      .map(
        (r) => `
      <tr>
        <td><strong>${escapeHtml(r.key_bits)}</strong></td>
        <td>${escapeHtml(r.succeeded)}/${escapeHtml(r.trials)}</td>
        <td>${escapeHtml(r.avg_seconds || "—")}</td>
        <td>${escapeHtml(r.min_seconds || "—")}</td>
        <td>${escapeHtml(r.max_seconds || "—")}</td>
        <td class="${r.status === "OK" ? "status-text-ok" : "status-text-alert"}">${escapeHtml(r.status)}</td>
        <td>${escapeHtml(r.algorithm)}</td>
      </tr>
    `
      )
      .join("");
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="7">Không tải được dữ liệu: ${escapeHtml(err.message)}</td></tr>`;
  }
}

document.getElementById("btn-reload-bench").addEventListener("click", loadBenchmarkData);

// CHƯƠNG 5.2: Unit Tests
document.getElementById("btn-run-tests").addEventListener("click", async (e) => {
  const btn = e.target;
  const out = document.getElementById("out-tests");
  btn.disabled = true;
  try {
    const d = await postJson("/api/tests/run", {});
    const rowsHtml = d.cases
      .map(
        (c) => `
      <tr>
        <td><code>${escapeHtml(c.name)}</code></td>
        <td>${escapeHtml(c.doc)}</td>
        <td class="${c.status === "PASS" ? "status-text-ok" : "status-text-alert"}">${c.status}</td>
      </tr>
    `
      )
      .join("");

    const skipNote = d.skipped ? ` (${d.skipped} SKIP)` : "";
    out.classList.remove("hidden", "state-ok", "state-alert");
    out.classList.add(d.failed === 0 ? "state-ok" : "state-alert");
    out.innerHTML = `
      <div class="result-header">
        <span class="${d.failed === 0 ? "status-text-ok" : "status-text-alert"}">${d.passed}/${d.total} TEST CASES PASS${escapeHtml(skipNote)}</span>
        <span>${d.elapsed_seconds}s</span>
      </div>
      <div class="table-scroll">
        <table class="editorial-table">
          <thead><tr><th>Hàm kiểm thử</th><th>Mô tả</th><th>Kết quả</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    `;
  } catch (err) {
    renderError(out, err.message);
  } finally {
    btn.disabled = false;
  }
});

// Tự động nạp dữ liệu Benchmark ngay khi mở trang
loadBenchmarkData();
