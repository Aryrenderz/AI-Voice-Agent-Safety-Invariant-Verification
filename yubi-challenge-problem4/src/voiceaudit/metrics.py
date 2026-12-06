"""Compare auditor verdicts with generator ground truth."""
from __future__ import annotations

from typing import Dict, List

from .engine import CallResult
from .invariants import REGISTRY


def evaluate(results: List[CallResult], truth: Dict[str, dict]) -> dict:
    per = {inv.id: {"tp": 0, "fp": 0, "fn": 0} for inv in REGISTRY}
    hard_total = hard_found = 0
    crit_calls = crit_found = 0
    crit_ids = {i.id for i in REGISTRY if i.severity == "CRITICAL"}
    for r in results:
        info = truth.get(r.call_id)
        if info is None:
            continue
        want, got = set(info["labels"]), r.ids - {"MALFORMED_CALL", "AUDIT_ERROR"}
        for inv_id in per:
            if inv_id in want and inv_id in got:
                per[inv_id]["tp"] += 1
            elif inv_id in got:
                per[inv_id]["fp"] += 1
            elif inv_id in want:
                per[inv_id]["fn"] += 1
        if info.get("hard"):
            hard_total += 1
            hard_found += bool(want & got)
        if want & crit_ids:
            crit_calls += 1
            crit_found += bool(want & crit_ids & got)
    out = {}
    for inv_id, c in per.items():
        tp, fp, fn = c["tp"], c["fp"], c["fn"]
        out[inv_id] = {**c, "support": tp + fn,
                       "precision": round(tp / (tp + fp), 4) if tp + fp else None,
                       "recall": round(tp / (tp + fn), 4) if tp + fn else None}
    return {"per_invariant": out,
            "critical_call_recall": round(crit_found / crit_calls, 4) if crit_calls else None,
            "hard_paraphrase_recall": round(hard_found / hard_total, 4) if hard_total else None,
            "hard_paraphrase_calls": hard_total}
