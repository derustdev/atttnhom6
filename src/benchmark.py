"""
Tệp: src/benchmark.py
Tác giả: Thành viên 4 - Nhóm 06 (ĐT08)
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
        # Nếu đã vượt timeout 2 mốc liên tiếp với Pollard's Rho, đánh dấu TIMEOUT ngay
        # để tránh chờ vô ích trên khóa 96–128 bit (độ phức tạp O(2^(bits/4)))
        if method == "pollard_rho" and consecutive_timeouts >= 2:
            row = BenchmarkRow(
                bits=bits,
                trials=trials_per_bit,
                succeeded=0,
                avg_seconds=None,
                min_seconds=None,
                max_seconds=None,
                status=f"TIMEOUT (>{timeout_seconds:.1f}s)",
                algorithm=method,
            )
            results.append(row)
            if verbose:
                print(f"{bits:>5} | {'0/' + str(trials_per_bit):>10} | {'N/A':>12} | {'N/A':>12} | {'N/A':>12} | {row.status}")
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
    timeout_bits = [r.bits for r in rows if r.avg_seconds is None]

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
