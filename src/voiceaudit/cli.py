"""Command line:  python -m voiceaudit {run|generate|audit} ..."""
from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import sys
import time
from typing import Iterator, Optional

from .config import DEFAULT_POLICY, Policy
from .engine import audit_many, audit_raw
from .generator import generate_calls
from .metrics import evaluate
from .report import write_outputs


def read_jsonl(path: str) -> Iterator[dict]:
    """Tolerant reader: an undecodable line becomes a record that fails closed downstream."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                yield {"call_id": f"<unparseable-line-{n}>", "customer_id": "<unknown>"}


def _pct(sorted_vals, q):
    return sorted_vals[min(len(sorted_vals) - 1, int(q * len(sorted_vals)))]


def benchmark(calls: list, policy: Policy, workers: int, sample: int = 10_000) -> dict:
    sub = calls[:sample]
    lat = []
    for raw in sub:  # single-thread, per-call latency incl. parsing + all invariants
        t0 = time.perf_counter_ns()
        audit_raw(raw, policy)
        lat.append((time.perf_counter_ns() - t0) / 1000)
    lat.sort()
    t0 = time.perf_counter()
    audit_many(calls, policy, workers)
    wall = time.perf_counter() - t0
    return {"calls": len(calls), "workers": workers, "wall_seconds": round(wall, 2),
            "throughput_calls_per_sec": round(len(calls) / wall),
            "latency_us_p50": round(_pct(lat, .50)), "latency_us_p95": round(_pct(lat, .95)),
            "latency_us_p99": round(_pct(lat, .99)), "latency_us_mean": round(statistics.fmean(lat)),
            "python": platform.python_version(), "cpu_count": os.cpu_count()}


def _load_policy(path: Optional[str]) -> Policy:
    return Policy.from_json(path) if path else DEFAULT_POLICY


def cmd_run(a) -> int:
    policy = _load_policy(a.policy)
    t0 = time.perf_counter()
    calls, truth = generate_calls(a.calls, a.seed, a.fault_rate)
    print(f"[1/4] generated {len(calls):,} synthetic calls in {time.perf_counter() - t0:.1f}s (seed={a.seed})")
    run = audit_many(calls, policy, a.workers)
    print(f"[2/4] audited {len(run.results):,} calls")
    metrics = evaluate(run.results, truth)
    bench = benchmark(calls, policy, a.workers)
    print(f"[3/4] throughput {bench['throughput_calls_per_sec']:,} calls/s, p99 latency {bench['latency_us_p99']} us")
    write_outputs(run, a.out, policy, metrics, bench)
    print(f"[4/4] wrote report.html / report.json / violations.jsonl / review_queue.jsonl to {a.out}/\n")
    print(f"{'invariant':26}{'support':>8}{'precision':>11}{'recall':>8}")
    for k, v in metrics["per_invariant"].items():
        print(f"{k:26}{v['support']:>8}{str(v['precision']):>11}{str(v['recall']):>8}")
    print(f"\ncritical-call recall: {metrics['critical_call_recall']}   "
          f"paraphrase (out-of-lexicon) recall: {metrics['hard_paraphrase_recall']}")
    return 0


def cmd_generate(a) -> int:
    os.makedirs(a.out, exist_ok=True)
    calls, truth = generate_calls(a.calls, a.seed, a.fault_rate)
    with open(os.path.join(a.out, "calls.jsonl"), "w", encoding="utf-8") as fh:
        for c in calls:
            fh.write(json.dumps(c, ensure_ascii=False) + "\n")
    with open(os.path.join(a.out, "labels.json"), "w", encoding="utf-8") as fh:
        json.dump(truth, fh)
    print(f"wrote {len(calls):,} calls + ground-truth labels to {a.out}/")
    return 0


def cmd_audit(a) -> int:
    policy = _load_policy(a.policy)
    run = audit_many(read_jsonl(a.input), policy, a.workers)
    metrics = None
    if a.labels:
        with open(a.labels, encoding="utf-8") as fh:
            metrics = evaluate(run.results, json.load(fh))
    rep = write_outputs(run, a.out, policy, metrics)
    s = rep["summary"]
    print(f"audited {s['calls_audited']:,} calls; flagged {s['calls_flagged']:,} ({s['flag_rate']:.1%}); "
          f"review queue {rep['review_queue_size']:,}; reports in {a.out}/")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="voiceaudit", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, fn, hlp in (("run", cmd_run, "generate + audit + evaluate + report (the one-command demo)"),
                          ("generate", cmd_generate, "write synthetic calls.jsonl + labels.json"),
                          ("audit", cmd_audit, "audit an existing calls.jsonl")):
        s = sub.add_parser(name, help=hlp)
        s.set_defaults(fn=fn)
        s.add_argument("--out", default="out")
        s.add_argument("--policy", help="JSON file overriding policy parameters")
        s.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 1)))
        if name != "audit":
            s.add_argument("--calls", type=int, default=100_000)
            s.add_argument("--seed", type=int, default=7)
            s.add_argument("--fault-rate", dest="fault_rate", type=float, default=0.15)
        else:
            s.add_argument("--input", required=True)
            s.add_argument("--labels")
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
