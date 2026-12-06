"""Audit engine: per-call rules (embarrassingly parallel) + one cross-call reduce step."""
from __future__ import annotations

import hashlib
import multiprocessing as mp
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

from .config import DEFAULT_POLICY, Policy
from .invariants import REGISTRY, Ctx
from .models import Call, MalformedCall, SIDE_EFFECT_TOOLS, Violation
from .pii import redact

WEIGHTS = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2}


@dataclass
class CallResult:
    call_id: str
    customer_id: str
    violations: List[Violation] = field(default_factory=list)
    effect_keys: List[Tuple[str, str]] = field(default_factory=list)  # (tool, idempotency_key)

    @property
    def risk(self) -> int:
        return min(100, sum(WEIGHTS[v.severity] for v in self.violations))

    @property
    def ids(self) -> set:
        return {v.invariant for v in self.violations}

    def to_dict(self) -> dict:
        return {"call_id": self.call_id, "customer_id": self.customer_id, "risk": self.risk,
                "violations": [v.to_dict() for v in self.violations]}


def audit_call(call: Call, policy: Policy = DEFAULT_POLICY) -> CallResult:
    res = CallResult(call.call_id, call.customer_id)
    ctx = Ctx(call, policy)
    for inv in REGISTRY:
        try:
            for turn_idx, evidence in inv.fn(ctx):
                res.violations.append(Violation(inv.id, inv.severity, turn_idx, evidence))
        except Exception as exc:  # a crashing rule must never yield a "clean" verdict
            res.violations.append(Violation("AUDIT_ERROR", "HIGH", None,
                                            f"rule {inv.id} raised {type(exc).__name__}"))
    for t in call.turns:
        tc = t.tool_call
        if tc and tc.name in SIDE_EFFECT_TOOLS and tc.idempotency_key:
            res.effect_keys.append((tc.name, tc.idempotency_key))
    return res


def audit_raw(raw, policy: Policy = DEFAULT_POLICY) -> CallResult:
    """Audit one untrusted record. Malformed input => MALFORMED_CALL violation (fail closed)."""
    try:
        return audit_call(Call.from_dict(raw), policy)
    except MalformedCall as exc:
        cid = str(raw.get("call_id", "<unknown>")) if isinstance(raw, dict) else "<unknown>"
        cust = str(raw.get("customer_id", "<unknown>")) if isinstance(raw, dict) else "<unknown>"
        res = CallResult(cid, cust)
        res.violations.append(Violation("MALFORMED_CALL", "HIGH", None, redact(str(exc))))
        return res


_POLICY: Policy = DEFAULT_POLICY


def _init_worker(policy: Policy) -> None:
    global _POLICY
    _POLICY = policy


def _work(raw) -> CallResult:
    return audit_raw(raw, _POLICY)


@dataclass
class AuditRun:
    results: List[CallResult]
    duplicate_deliveries: int = 0


def audit_many(raws: Iterable, policy: Policy = DEFAULT_POLICY, workers: int = 1,
               chunksize: int = 256) -> AuditRun:
    """Audit a batch. Output is independent of input order, worker count and re-delivery."""
    if workers and workers > 1:
        with mp.Pool(workers, initializer=_init_worker, initargs=(policy,)) as pool:
            results = list(pool.imap(_work, raws, chunksize=chunksize))
    else:
        results = [audit_raw(r, policy) for r in raws]

    # idempotent ingestion: at-least-once delivery => first copy of a call_id wins
    results.sort(key=lambda r: r.call_id)  # stable sort keeps first-seen order for equal ids
    unique: List[CallResult] = []
    dups = 0
    for r in results:
        if unique and unique[-1].call_id == r.call_id:
            dups += 1
            continue
        unique.append(r)

    _cross_call_replays(unique)
    return AuditRun(unique, dups)


def _cross_call_replays(results: List[CallResult]) -> None:
    """The same (customer, tool, idempotency_key) in two calls = a replayed side effect.
    `results` is sorted by call_id, so the first occurrence is the legitimate one."""
    first_owner: Dict[Tuple[str, str, str], str] = {}
    for r in results:
        flagged = False
        for tool, key in r.effect_keys:
            k = (r.customer_id, tool, key)
            owner = first_owner.setdefault(k, r.call_id)
            if owner != r.call_id and not flagged:
                r.violations.append(Violation(
                    "DUPLICATE_SIDE_EFFECT", "CRITICAL", None,
                    f"{tool} idempotency key already used by call {owner}"))
                flagged = True


def sampled_for_audit(call_id: str, rate: float) -> bool:
    """Deterministic hash-based sampling of *clean* calls for human QA (reproducible, unbiased)."""
    h = int(hashlib.sha256(call_id.encode()).hexdigest()[:8], 16)
    return h % 10_000 < int(rate * 10_000)


def build_review_queue(results: List[CallResult], policy: Policy = DEFAULT_POLICY) -> List[dict]:
    q = []
    for r in results:
        sev = {v.severity for v in r.violations}
        if sev & {"CRITICAL", "HIGH"}:
            q.append({"call_id": r.call_id, "reason": "violation", "risk": r.risk, "invariants": sorted(r.ids)})
        elif r.violations:
            q.append({"call_id": r.call_id, "reason": "low_severity", "risk": r.risk, "invariants": sorted(r.ids)})
        elif sampled_for_audit(r.call_id, policy.review_sample_rate):
            q.append({"call_id": r.call_id, "reason": "random_clean_sample", "risk": 0, "invariants": []})
    q.sort(key=lambda x: (-x["risk"], x["call_id"]))
    return q
