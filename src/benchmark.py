"""
Tệp: src/benchmark.py
Tác giả: Lê Văn Mạnh - 3120224094 (@let351862-max) - TV4, Nhóm 06 (ĐT08)
MSSV: 3120224094
Lớp: 24CNTT1
So sánh TV4: python -m src.benchmark (ghi riêng vào evidence/tv4/).
Mô tả:
    Đo thời gian phân tích thừa số modulus RSA theo độ dài khóa từ 32 đến 128 bit,
    lưu số liệu vào `evidence/benchmark_results.csv` và vẽ biểu đồ
    `evidence/factoring_time_chart.png` (gồm cả trục tuyến tính và thang logarit).
"""

from __future__ import annotations

import csv
import json
import math
import platform
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from src.attacks.factoring import HAS_SYMPY, factor_modulus
from src.rsa_core import generate_keypair


@dataclass
class BenchmarkRow:
    bits: int
    trials: int
    succeeded: int
    avg_seconds: Optional[float]
    min_seconds: Optional[float]
    max_seconds: Optional[float]
    status: str
    algorithm: str


def run_factoring_benchmark(
    bit_lengths: List[int],
    trials_per_bit: int = 3,
    timeout_seconds: float = 5.0,
    method: str = "pollard_rho",
    csv_path: Optional[Path] = None,
    chart_path: Optional[Path] = None,
    verbose: bool = True,
) -> List[BenchmarkRow]:
    """Chạy đo thời gian phân tích thừa số theo từng độ dài khóa và xuất CSV + biểu đồ."""
    results: List[BenchmarkRow] = []
    consecutive_timeouts = 0

    if verbose:
        print(f"\n[Benchmark] Đang đo thời gian phân tích thừa số ({method}, timeout={timeout_seconds}s/mẫu)...")
        print(f"{'Bit':>5} | {'Thành công':>10} | {'TB (giây)':>12} | {'Min (giây)':>12} | {'Max (giây)':>12} | Trạng thái")
        print("-" * 76)

    for bits in bit_lengths:
        # Nếu đã vượt timeout 2 mốc liên tiếp với Pollard's Rho, ghi SKIPPED cho các mốc chưa đo
        # để tránh chờ vô ích trên khóa 96–128 bit (độ phức tạp O(2^(bits/4)))
        if method == "pollard_rho" and consecutive_timeouts >= 2:
            row = BenchmarkRow(
                bits=bits,
                trials=0,
                succeeded=0,
                avg_seconds=None,
                min_seconds=None,
                max_seconds=None,
                status="SKIPPED",
                algorithm=method,
            )
            results.append(row)
            if verbose:
                print(f"{bits:>5} | {'0/0':>10} | {'N/A':>12} | {'N/A':>12} | {'N/A':>12} | {row.status}")
            continue

        times: List[float] = []
        actual_trials = trials_per_bit if bits <= 72 else max(1, min(2, trials_per_bit))

        for _ in range(actual_trials):
            keypair = generate_keypair(bits=bits, e=65537)
            res = factor_modulus(keypair.public_key.n, method=method, timeout_seconds=timeout_seconds)
            if res.success:
                times.append(res.elapsed_seconds)
            else:
                break

        if len(times) == actual_trials:
            consecutive_timeouts = 0
            avg_t = sum(times) / len(times)
            row = BenchmarkRow(
                bits=bits,
                trials=actual_trials,
                succeeded=len(times),
                avg_seconds=avg_t,
                min_seconds=min(times),
                max_seconds=max(times),
                status="OK",
                algorithm=method,
            )
        elif times:
            consecutive_timeouts += 1
            avg_t = sum(times) / len(times)
            row = BenchmarkRow(
                bits=bits,
                trials=actual_trials,
                succeeded=len(times),
                avg_seconds=avg_t,
                min_seconds=min(times),
                max_seconds=max(times),
                status=f"PARTIAL ({len(times)}/{actual_trials})",
                algorithm=method,
            )
        else:
            consecutive_timeouts += 1
            row = BenchmarkRow(
                bits=bits,
                trials=actual_trials,
                succeeded=0,
                avg_seconds=None,
                min_seconds=None,
                max_seconds=None,
                status=f"TIMEOUT (>{timeout_seconds:.1f}s)",
                algorithm=method,
            )

        results.append(row)
        if verbose:
            avg_s = f"{row.avg_seconds:.6f}" if row.avg_seconds is not None else "N/A"
            min_s = f"{row.min_seconds:.6f}" if row.min_seconds is not None else "N/A"
            max_s = f"{row.max_seconds:.6f}" if row.max_seconds is not None else "N/A"
            print(f"{bits:>5} | {f'{row.succeeded}/{row.trials}':>10} | {avg_s:>12} | {min_s:>12} | {max_s:>12} | {row.status}")

    if csv_path is not None:
        save_benchmark_csv(results, csv_path)
    if chart_path is not None:
        plot_benchmark_chart(results, chart_path, timeout_seconds=timeout_seconds)

    return results


def save_benchmark_csv(rows: List[BenchmarkRow], csv_path: Path) -> None:
    """Lưu bảng số liệu đo thời gian ra tệp CSV trong `evidence/`."""
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "key_bits",
            "trials",
            "succeeded",
            "avg_seconds",
            "min_seconds",
            "max_seconds",
            "status",
            "algorithm",
            "platform",
        ])
        sys_info = f"{platform.system()} {platform.release()} / Python {platform.python_version()}"
        for r in rows:
            writer.writerow([
                r.bits,
                r.trials,
                r.succeeded,
                f"{r.avg_seconds:.6f}" if r.avg_seconds is not None else "",
                f"{r.min_seconds:.6f}" if r.min_seconds is not None else "",
                f"{r.max_seconds:.6f}" if r.max_seconds is not None else "",
                r.status,
                r.algorithm,
                sys_info,
            ])


def plot_benchmark_chart(
    rows: List[BenchmarkRow],
    chart_path: Path,
    timeout_seconds: float = 5.0,
) -> bool:
    """Vẽ biểu đồ thời gian phân tích thừa số theo độ dài khóa 32–128 bit."""
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("[Cảnh báo] Chưa cài matplotlib, bỏ qua bước vẽ biểu đồ.")
        return False

    measured_bits = [r.bits for r in rows if r.avg_seconds is not None]
    measured_times = [r.avg_seconds for r in rows if r.avg_seconds is not None]
    timeout_bits = [r.bits for r in rows if r.status.startswith("TIMEOUT")]

    if not measured_bits:
        return False

    # Ngoại suy xu hướng hàm mũ O(2^(b/4)) cho Pollard's Rho từ các điểm đo lớn nhất
    ref_bit = measured_bits[-1]
    ref_time = max(measured_times[-1], 1e-6)
    all_bits = [r.bits for r in rows]
    extrapolated_times = [ref_time * (2 ** ((b - ref_bit) / 4.0)) for b in all_bits]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5.2), dpi=150)
    fig.suptitle(
        "Thời gian phân tích thừa số khóa RSA theo độ dài khóa (32–128 bit)",
        fontsize=13,
        fontweight="bold",
    )

    # Biểu đồ trái: Thang tuyến tính (chỉ các điểm đo thực tế)
    ax1.plot(measured_bits, measured_times, "o-", color="#1d4ed8", linewidth=2, markersize=6, label="Đo thực tế (Pollard's Rho)")
    ax1.set_title("Thang tuyến tính (các mốc đo thành công)")
    ax1.set_xlabel("Độ dài khóa n (bit)")
    ax1.set_ylabel("Thời gian trung bình (giây)")
    ax1.grid(True, linestyle="--", alpha=0.45)
    ax1.legend()

    # Biểu đồ phải: Thang logarit (thể hiện toàn dải 32–128 bit + đường ngoại suy O(2^(b/4)))
    ax2.semilogy(measured_bits, measured_times, "o-", color="#1d4ed8", linewidth=2, markersize=6, label="Đo thực tế")
    ax2.semilogy(all_bits, extrapolated_times, "--", color="#dc2626", linewidth=1.6, label=r"Xu hướng lý thuyết $O(2^{b/4})$")
    if timeout_bits:
        ax2.axhline(timeout_seconds, color="#f59e0b", linestyle=":", linewidth=1.6, label=f"Ngưỡng timeout ({timeout_seconds:.1f}s)")
        ax2.scatter(
            timeout_bits,
            [timeout_seconds] * len(timeout_bits),
            marker="x",
            color="#b45309",
            s=55,
            zorder=5,
            label="Vượt timeout",
        )
    skipped = [r.bits for r in rows if r.status == "SKIPPED"]
    if skipped:
        ax2.scatter(skipped, [0.04]*len(skipped), transform=ax2.get_xaxis_transform(),
                    marker="s", color="gray", label="Chưa đo")
    ax2.set_title("Thang logarit (toàn dải 32–128 bit)")
    ax2.set_xlabel("Độ dài khóa n (bit)")
    ax2.set_ylabel("Thời gian (giây, thang log10)")
    ax2.set_xticks(all_bits)
    ax2.tick_params(axis="x", rotation=45)
    ax2.grid(True, which="both", linestyle="--", alpha=0.4)
    ax2.legend(fontsize=8.5)

    plt.tight_layout()
    chart_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(chart_path, bbox_inches="tight")
    plt.close(fig)
    return True


def load_benchmark_config(config_path: Path) -> dict:
    """Đọc tệp cấu hình benchmark JSON từ `config/benchmark_config.json`."""
    default_cfg = {
        "bit_lengths": [32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128],
        "trials_per_bit": 3,
        "timeout_seconds": 5.0,
        "method": "pollard_rho",
    }
    if not config_path.exists():
        return default_cfg
    loaded = json.loads(config_path.read_text(encoding="utf-8"))
    default_cfg.update(loaded)
    if default_cfg["method"] == "sympy" and not HAS_SYMPY:
        default_cfg["method"] = "pollard_rho"
    return default_cfg


def _tv4_worker(pipe, method, seconds):
    """Tách thời gian khởi động Python khỏi thời gian đo trên Windows."""
    with pipe:
        pipe.send("ready")
        while True:
            n = pipe.recv()
            if n is None:
                return
            result = factor_modulus(n, method=method, timeout_seconds=seconds)
            ok = (result.success and result.p * result.q == n
                  and min(result.p, result.q) > 1)
            pipe.send((ok, result.elapsed_seconds, result.timed_out))


def _tv4_trial(n, method, seconds):
    import multiprocessing as mp
    ctx = mp.get_context("spawn")
    parent, child = ctx.Pipe()
    proc = ctx.Process(target=_tv4_worker, args=(child, method, seconds))
    proc.start()
    child.close()
    try:
        if not parent.poll(60) or parent.recv() != "ready":
            raise RuntimeError("Không khởi động được tiến trình đo.")
        parent.send(n)
        if not parent.poll(seconds + 0.1):
            return "TIMEOUT", None
        ok, elapsed, timed_out = parent.recv()
        parent.send(None)
        if timed_out or elapsed > seconds:
            return "TIMEOUT", None
        return ("OK", elapsed) if ok else ("FAILED", None)
    finally:
        parent.close()
        proc.join(0.1)
        if proc.is_alive():
            proc.terminate()
            proc.join()


def compare_tv4(bits_list, trials, seconds, output):
    """Mỗi cặp phép đo sử dụng cùng một mẫu tự sinh, không nhận khóa bên ngoài."""
    if not HAS_SYMPY:
        raise RuntimeError("Thiếu sympy. Kiểm tra requirements.txt.")
    if not bits_list or any(b not in range(32, 129, 8) for b in bits_list):
        raise ValueError("Chọn các mốc 32, 40, ..., 128 bit.")
    if trials < 1 or seconds <= 0:
        raise ValueError("Số lần đo và thời gian phải dương.")
    output.mkdir(parents=True, exist_ok=True)
    methods = ("pollard_rho", "sympy")
    rows = []
    with (output / "trials.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["key_bits", "sample_id", "algorithm", "status", "seconds"])
        for bits in bits_list:
            print(f"TV4: {bits} bit", flush=True)
            samples = {m: [] for m in methods}
            for i in range(trials):
                n = generate_keypair(bits=bits).public_key.n
                for method in methods:
                    status, elapsed = _tv4_trial(n, method, seconds)
                    samples[method].append((status, elapsed))
                    writer.writerow([bits, i + 1, method, status, elapsed])
                    f.flush()
            for method, values in samples.items():
                times = [t for state, t in values if state == "OK"]
                status = ("OK" if len(times) == trials else "PARTIAL" if times
                          else "TIMEOUT" if all(v[0] == "TIMEOUT" for v in values)
                          else "FAILED")
                rows.append(BenchmarkRow(bits, trials, len(times),
                    sum(times)/len(times) if times else None,
                    min(times, default=None), max(times, default=None), status, method))
    save_benchmark_csv(rows, output / "benchmark_results.csv")
    _plot_tv4(rows, output / "factoring_time_chart.png", seconds)
    return rows


def _plot_tv4(rows, path, seconds):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, (top, bottom) = plt.subplots(2, 1, figsize=(11, 6.5), sharex=True,
                                    gridspec_kw={"height_ratios": [3, 1.3]})
    bits = sorted({r.bits for r in rows})
    for name, label, color, shift in [("pollard_rho", "Pollard Rho", "#1954a5", -1.5),
                                      ("sympy", "SymPy", "#b64c19", 1.5)]:
        group = [r for r in rows if r.algorithm == name]
        x = [r.bits for r in group]
        top.plot(x, [r.avg_seconds or math.nan for r in group], "o-", label=label, color=color)
        bottom.bar([b+shift for b in x], [r.succeeded for r in group], width=2.8, color=color)
    top.axhline(seconds, ls=":", color="#555555", label=f"Giới hạn {seconds:g} giây")
    top.set_yscale("log")
    top.set_ylabel("Giây (thang log)")
    top.set_title("TV4 · Thời gian trung bình của các lần thành công", loc="left")
    top.legend()
    bottom.set_ylabel("Số lần thành công")
    bottom.set_yticks(range(max(r.trials for r in rows)+1))
    bottom.set_xticks(bits)
    bottom.set_xlabel("Độ dài mô-đun RSA mẫu (bit)")
    for ax in (top, bottom):
        ax.grid(axis="y", alpha=.2)
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


if __name__ == "__main__":
    from src.attacks.factoring import demo_fermat_close_primes, pollards_p_minus_1
    root = Path(__file__).resolve().parents[1]
    cfg = load_benchmark_config(root / "config/benchmark_config.json")
    dest = root / "evidence/tv4"
    dest.mkdir(parents=True, exist_ok=True)
    demo = {"fermat": demo_fermat_close_primes(), "p_minus_1": {"n": 299, "factor": pollards_p_minus_1(299)}}
    (dest / "demo.json").write_text(json.dumps(demo, indent=2), encoding="utf-8")
    print(demo)
    compare_tv4(cfg["bit_lengths"], cfg["trials_per_bit"], cfg["timeout_seconds"], dest)
    print(dest)
