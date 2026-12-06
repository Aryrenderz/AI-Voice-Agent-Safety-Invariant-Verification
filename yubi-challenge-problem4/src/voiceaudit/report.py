"""Write machine-readable (JSON/JSONL) and human-readable (static HTML) reports."""
from __future__ import annotations

import html
import json
import os
from collections import Counter
from typing import Dict, List, Optional

from .engine import AuditRun, CallResult, build_review_queue
from .invariants import REGISTRY


def summarise(run: AuditRun) -> dict:
    by_inv, calls_by_inv = Counter(), Counter()
    for r in run.results:
        for i in r.ids:
            calls_by_inv[i] += 1
        for v in r.violations:
            by_inv[v.invariant] += 1
    flagged = sum(1 for r in run.results if r.violations)
    meta = {i.id: i for i in REGISTRY}
    rows = []
    for inv_id, n in sorted(calls_by_inv.items(), key=lambda kv: (-kv[1], kv[0])):
        m = meta.get(inv_id)
        rows.append({"invariant": inv_id, "severity": m.severity if m else "HIGH",
                     "title": m.title if m else "Fail-closed audit finding", "calls_affected": n})
    return {"calls_audited": len(run.results), "calls_flagged": flagged,
            "flag_rate": round(flagged / max(1, len(run.results)), 4),
            "duplicate_deliveries_ignored": run.duplicate_deliveries, "by_invariant": rows}


def write_outputs(run: AuditRun, out_dir: str, policy, metrics: Optional[dict] = None,
                  benchmark: Optional[dict] = None) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    summary = summarise(run)
    queue = build_review_queue(run.results, policy)
    with open(os.path.join(out_dir, "violations.jsonl"), "w", encoding="utf-8") as fh:
        for r in run.results:
            if r.violations:
                fh.write(json.dumps(r.to_dict(), ensure_ascii=False, sort_keys=True) + "\n")
    with open(os.path.join(out_dir, "review_queue.jsonl"), "w", encoding="utf-8") as fh:
        for item in queue:
            fh.write(json.dumps(item, sort_keys=True) + "\n")
    report = {"summary": summary, "review_queue_size": len(queue), "evaluation": metrics, "benchmark": benchmark}
    with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
    with open(os.path.join(out_dir, "report.html"), "w", encoding="utf-8") as fh:
        fh.write(render_html(summary, run.results, queue, metrics, benchmark))
    return report


_CSS = ("body{font:14px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:1000px;padding:0 1rem;color:#1b1f24}"
        "h1{font-size:1.4rem}h2{font-size:1.05rem;margin-top:2rem}table{border-collapse:collapse;width:100%}"
        "th,td{padding:.35rem .6rem;border-bottom:1px solid #e3e6ea;text-align:left;vertical-align:top}"
        ".kpi{display:flex;gap:1rem;flex-wrap:wrap}.kpi div{background:#f4f6f8;padding:.7rem 1rem;border-radius:8px}"
        ".kpi b{display:block;font-size:1.4rem}.bar{background:#d9534f;height:10px;border-radius:5px}"
        ".CRITICAL{color:#b02a37;font-weight:600}.HIGH{color:#b35c00;font-weight:600}.MEDIUM{color:#6b6b00}"
        "code{background:#f4f6f8;padding:0 .25rem;border-radius:3px}"
        "@media(prefers-color-scheme:dark){body{background:#111418;color:#e6e8eb}.kpi div,code{background:#1c2128}"
        "th,td{border-color:#2a3038}}")


def _e(x) -> str:
    return html.escape(str(x), quote=True)  # transcripts are untrusted: always escape


def render_html(summary: dict, results: List[CallResult], queue: List[dict],
                metrics: Optional[dict], benchmark: Optional[dict]) -> str:
    top = max((r["calls_affected"] for r in summary["by_invariant"]), default=1)
    rows = "".join(
        f"<tr><td><code>{_e(r['invariant'])}</code></td><td class='{_e(r['severity'])}'>{_e(r['severity'])}</td>"
        f"<td>{_e(r['title'])}</td><td>{r['calls_affected']}</td>"
        f"<td style='width:20%'><div class='bar' style='width:{100 * r['calls_affected'] // top}%'></div></td></tr>"
        for r in summary["by_invariant"])
    worst = sorted((r for r in results if r.violations), key=lambda r: (-r.risk, r.call_id))[:25]
    worst_rows = "".join(
        f"<tr><td><code>{_e(r.call_id)}</code></td><td>{r.risk}</td><td>" +
        "<br>".join(f"<span class='{_e(v.severity)}'>{_e(v.invariant)}</span>"
                    f"{'' if v.turn_idx is None else ' @turn ' + str(v.turn_idx)} - {_e(v.evidence)}"
                    for v in r.violations) + "</td></tr>" for r in worst)
    eval_html = ""
    if metrics:
        er = "".join(f"<tr><td><code>{_e(k)}</code></td><td>{v['support']}</td><td>{_e(v['precision'])}</td>"
                     f"<td>{_e(v['recall'])}</td></tr>" for k, v in metrics["per_invariant"].items())
        eval_html = ("<h2>Detection quality vs. injected ground truth</h2><table><tr><th>Invariant</th><th>Support</th>"
                     f"<th>Precision</th><th>Recall</th></tr>{er}</table>"
                     f"<p>Critical-call recall: <b>{_e(metrics['critical_call_recall'])}</b> &middot; recall on paraphrases "
                     f"outside the lexicon: <b>{_e(metrics['hard_paraphrase_recall'])}</b> "
                     f"({metrics['hard_paraphrase_calls']} calls)</p>")
    bench = ""
    if benchmark:
        bench = ("<h2>Performance</h2><p>" + " &middot; ".join(f"{_e(k)}: <b>{_e(v)}</b>" for k, v in benchmark.items()) + "</p>")
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>Voice agent audit report</title><style>{_CSS}</style></head><body>"
            f"<h1>Voice agent audit report</h1><div class='kpi'><div><b>{summary['calls_audited']:,}</b>calls audited</div>"
            f"<div><b>{summary['calls_flagged']:,}</b>calls flagged ({summary['flag_rate']:.1%})</div>"
            f"<div><b>{len(queue):,}</b>in human review queue</div></div>"
            f"<h2>Violations by invariant</h2><table><tr><th>Invariant</th><th>Severity</th><th>Rule</th><th>Calls</th><th></th></tr>{rows}</table>"
            f"{eval_html}{bench}<h2>25 highest-risk calls (evidence is PII-redacted)</h2>"
            f"<table><tr><th>Call</th><th>Risk</th><th>Findings</th></tr>{worst_rows}</table></body></html>")
