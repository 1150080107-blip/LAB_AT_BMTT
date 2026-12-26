"""run_all.py — Orchestrator: chạy toàn bộ thực nghiệm cho mọi scale × algorithm.

Hỗ trợ ``--runs N`` để chạy N lần độc lập (yêu cầu "≥3 lần chạy") + tính
mean/std/CI (độ ổn định). Mỗi lần chạy tạo keypair mới (RSA keygen ngẫu nhiên).

Cách chạy:
    python -m experiments.run_all --scales 100 1000 10000 --runs 3 --reset --no-files

Output: data/results/*.csv + summary.json + summary_runs.csv + summary_stats.csv
+ logs/run_all_*.log.
"""
import argparse
import json
import logging
import statistics

from .common import (
    ALGORITHMS, RESULTS_DIR, build_log, gen_keypair, read_manifest,
    reset_csv, setup_logging, time_fn, write_csv,
)
from .gen_input import generate as gen_input_generate
from .measure_proof_size import FIELDS as PS_FIELDS, CSV_PATH as PS_CSV, measure as measure_proof_size
from .measure_tamper_detection import FIELDS as TD_FIELDS, CSV_PATH as TD_CSV, measure as measure_tamper
from .measure_throughput import FIELDS as TP_FIELDS, CSV_PATH as TP_CSV, measure as measure_throughput
from .measure_verify_time import FIELDS as VT_FIELDS, CSV_PATH as VT_CSV, measure as measure_verify_time

RUNS_CSV = RESULTS_DIR / "summary_runs.csv"
STATS_CSV = RESULTS_DIR / "summary_stats.csv"

# Các metric số học cần tính mean/std/CI (tamper_all_detected: bool -> int).
NUMERIC_METRICS = [
    "entries_per_second",
    "sign_per_record_seconds",
    "signature_bytes",
    "inclusion_proof_avg_bytes",
    "consistency_proof_avg_bytes",
    "inclusion_verify_seconds",
    "consistency_verify_seconds",
    "signature_verify_seconds",
    "build_log_seconds",
    "tamper_all_detected",
]


def run_scale(n: int, algorithm: str, repetitions: int = 20) -> dict:
    """Chạy toàn bộ measure cho 1 (n, algorithm). Trả summary dict."""
    logging.info("=== n=%d algorithm=%s ===", n, algorithm)
    priv, pub = gen_keypair(algorithm)
    try:
        shas = read_manifest(n)
    except FileNotFoundError:
        logging.info("manifest_%d không có, sinh mới...", n)
        gen_input_generate(n)
        shas = read_manifest(n)

    tp_rows, tp_time = time_fn(measure_throughput, n, shas, priv, algorithm)
    for r in tp_rows:
        _append(TP_CSV, r, TP_FIELDS)
    logging.info("throughput: %s", {k: v for k, v in tp_rows[0].items() if k in
                                   ("entries_per_second", "sign_per_record_seconds", "signature_bytes")})

    log = build_log(n, shas, priv, algorithm)

    ps_rows = measure_proof_size(log, n, algorithm)
    for r in ps_rows:
        _append(PS_CSV, r, PS_FIELDS)
    inc_sizes = [r["byte_size"] for r in ps_rows if r["proof_type"] == "inclusion"]
    con_sizes = [r["byte_size"] for r in ps_rows if r["proof_type"] == "consistency"]
    logging.info("proof_size: inclusion avg=%d bytes, consistency avg=%d bytes",
                 _avg(inc_sizes), _avg(con_sizes))

    vt_rows = measure_verify_time(log, n, algorithm, pub, repetitions=repetitions)
    for r in vt_rows:
        _append(VT_CSV, r, VT_FIELDS)
    for r in vt_rows:
        logging.info("  %s: %.6f s/op", r["operation"], r["seconds_per_op"])

    td_rows = measure_tamper(log, n, algorithm, priv, pub)
    for r in td_rows:
        _append(TD_CSV, r, TD_FIELDS)
    all_detected = all(r["detected"] for r in td_rows)
    logging.info("tamper: %d/%d detected = %s", sum(r["detected"] for r in td_rows), len(td_rows),
                 "ALL" if all_detected else "MISSING!")

    return {
        "n": n, "algorithm": algorithm,
        "entries_per_second": tp_rows[0]["entries_per_second"],
        "sign_per_record_seconds": tp_rows[0]["sign_per_record_seconds"],
        "signature_bytes": tp_rows[0]["signature_bytes"],
        "inclusion_proof_avg_bytes": _avg(inc_sizes),
        "consistency_proof_avg_bytes": _avg(con_sizes),
        "inclusion_verify_seconds": _op(vt_rows, "inclusion_verify"),
        "consistency_verify_seconds": _op(vt_rows, "consistency_verify"),
        "signature_verify_seconds": _op(vt_rows, "signature_verify"),
        "tamper_all_detected": all_detected,
        "build_log_seconds": tp_time,
    }


def _append(path, row, fields):
    from .common import append_csv
    append_csv(path, row, fields)


def _avg(xs):
    return sum(xs) / len(xs) if xs else 0.0


def _op(rows, name):
    for r in rows:
        if r["operation"] == name:
            return r["seconds_per_op"]
    return None


# Giá trị t (0.975, df=n-1) cho CI 95% (bảng t, dùng cho n nhỏ).
_T_VALUES = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447,
             7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228}


def _t_value(n):
    return _T_VALUES.get(n, 1.960)  # n>10 -> xấp xỉ 1.96


def compute_stats(runs_summaries: list[dict]) -> list[dict]:
    """Nhóm theo (n, algorithm), tính mean/std/min/max/CI95 cho từng metric."""
    from collections import defaultdict
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for s in runs_summaries:
        groups[(s["n"], s["algorithm"])].append(s)
    rows = []
    for (n, alg), items in sorted(groups.items()):
        nruns = len(items)
        for metric in NUMERIC_METRICS:
            vals = [int(it[metric]) if isinstance(it[metric], bool) else float(it[metric])
                    for it in items]
            mean = statistics.mean(vals)
            if nruns >= 2:
                sd = statistics.stdev(vals)
                se = sd / (nruns ** 0.5)
                t = _t_value(nruns - 1)
                ci_lo, ci_hi = mean - t * se, mean + t * se
            else:
                sd = 0.0
                ci_lo = ci_hi = mean
            rows.append({
                "n": n, "algorithm": alg, "metric": metric,
                "n_runs": nruns, "mean": mean, "std": sd,
                "min": min(vals), "max": max(vals),
                "ci95_low": ci_lo, "ci95_high": ci_hi,
            })
    return rows


def main():
    p = argparse.ArgumentParser(description="Chạy toàn bộ thực nghiệm DT109.")
    p.add_argument("--scales", type=int, nargs="+", default=[100, 1000, 10000])
    p.add_argument("--algorithms", nargs="+", default=list(ALGORITHMS))
    p.add_argument("--repetitions", type=int, default=20)
    p.add_argument("--runs", type=int, default=1, help="Số lần chạy độc lập (≥3 để đánh giá độ ổn định).")
    p.add_argument("--reset", action="store_true", help="Xoá CSV cũ trước khi chạy.")
    p.add_argument("--no-files", action="store_true", help="gen_input: không ghi file artifact (chỉ manifest).")
    args = p.parse_args()

    setup_logging("run_all")
    logging.info("scales=%s algorithms=%s repetitions=%d runs=%d", args.scales,
                 args.algorithms, args.repetitions, args.runs)

    if args.reset:
        for pth in (TP_CSV, PS_CSV, VT_CSV, TD_CSV, RUNS_CSV, STATS_CSV):
            reset_csv(pth)
            logging.info("reset %s", pth)

    all_runs_summaries: list[dict] = []
    runs_fieldnames = ["run", "n", "algorithm"] + NUMERIC_METRICS

    for run_idx in range(1, args.runs + 1):
        logging.info("############ RUN %d/%d ############", run_idx, args.runs)
        for n in args.scales:
            try:
                read_manifest(n)
            except FileNotFoundError:
                logging.info("sinh manifest_%d...", n)
                gen_input_generate(n, write_files=not args.no_files)
            for alg in args.algorithms:
                try:
                    s = run_scale(n, alg, repetitions=args.repetitions)
                    s["run"] = run_idx
                    all_runs_summaries.append(s)
                    row = {k: s[k] for k in ["run", "n", "algorithm"] + NUMERIC_METRICS}
                    _append(RUNS_CSV, row, runs_fieldnames)
                except Exception as e:  # noqa: BLE001
                    logging.exception("FAIL run=%d n=%d alg=%s: %s", run_idx, n, alg, e)

    # summary.json = lần chạy đầu (giữ tương thích)
    first_run = [s for s in all_runs_summaries if s["run"] == 1]
    summary_path = RESULTS_DIR / "summary.json"
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with summary_path.open("w", encoding="utf-8") as f:
        json.dump(first_run, f, indent=2, ensure_ascii=False)
    logging.info("summary written: %s", summary_path)

    # Stats (mean/std/CI) nếu >=2 runs
    if args.runs >= 2:
        stats = compute_stats(all_runs_summaries)
        stats_fields = ["n", "algorithm", "metric", "n_runs", "mean", "std",
                        "min", "max", "ci95_low", "ci95_high"]
        write_csv(STATS_CSV, stats, stats_fields)
        logging.info("stats written: %s (%d rows)", STATS_CSV, len(stats))

    print("\n=== SUMMARY (run 1) ===")
    for s in first_run:
        print(json.dumps({k: v for k, v in s.items() if k != "run"}, ensure_ascii=False))
    if args.runs >= 2:
        print("\n=== STATS (mean ± std over %d runs) ===" % args.runs)
        for st in stats:
            print(f"n={st['n']} {st['algorithm']:14s} {st['metric']:28s} "
                  f"mean={st['mean']:.6g} std={st['std']:.6g} "
                  f"CI95=[{st['ci95_low']:.6g}, {st['ci95_high']:.6g}]")


if __name__ == "__main__":
    main()
