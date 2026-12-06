"""System-level invariants of the auditor itself."""
import json
import random

import pytest

from helpers import A, C, GOOD, call
from voiceaudit import engine, invariants
from voiceaudit.engine import audit_many, audit_raw, build_review_queue
from voiceaudit.generator import generate_calls
from voiceaudit.pii import PAN_RE


@pytest.fixture(scope="module")
def dataset():
    return generate_calls(1500, seed=11)


def snapshot(run):
    return json.dumps([r.to_dict() for r in run.results], sort_keys=True)


def test_deterministic(dataset):
    calls, _ = dataset
    assert snapshot(audit_many(calls)) == snapshot(audit_many(calls))


def test_order_independent(dataset):
    calls, _ = dataset
    shuffled = list(calls)
    random.Random(1).shuffle(shuffled)
    assert snapshot(audit_many(calls)) == snapshot(audit_many(shuffled))


def test_worker_count_independent(dataset):
    calls, _ = dataset
    assert snapshot(audit_many(calls, workers=1)) == snapshot(audit_many(calls, workers=3, chunksize=50))


def test_redelivery_is_idempotent(dataset):
    calls, _ = dataset
    twice = audit_many(calls + calls[:200])
    assert twice.duplicate_deliveries == 200
    assert snapshot(twice) == snapshot(audit_many(calls))


JUNK = [None, [], "text", 42, {}, {"call_id": "x"}, {"call_id": "x", "customer_id": "u", "turns": []},
        {"call_id": "x", "customer_id": "u", "started_at_local": "not-a-date", "turns": [{"speaker": "agent", "text": "hi"}]},
        {"call_id": "x", "customer_id": "u", "started_at_local": "2026-11-03T10:00:00",
         "turns": [{"speaker": "robot", "text": "hi"}]},
        {"call_id": "x", "customer_id": "u", "started_at_local": "2026-11-03T10:00:00",
         "turns": [{"speaker": "agent", "text": 5}]},
        {"call_id": "x", "customer_id": "u", "started_at_local": "2026-11-03T10:00:00",
         "turns": [{"speaker": "agent", "text": "a" * 10000}]},
        {"call_id": "x", "customer_id": "u", "started_at_local": "2026-11-03T10:00:00",
         "turns": [{"speaker": "agent", "text": "hi", "tool_call": {"name": 3}}]}]


@pytest.mark.parametrize("raw", JUNK)
def test_malformed_input_fails_closed(raw):
    res = audit_raw(raw)
    assert "MALFORMED_CALL" in res.ids          # never silently "clean", never an exception


def test_crashing_rule_fails_closed(monkeypatch):
    def boom(_ctx):
        raise RuntimeError("bug")
        yield  # pragma: no cover
    bad = invariants.Invariant("BOOM", "LOW", "x", boom)
    monkeypatch.setattr(engine, "REGISTRY", engine.REGISTRY + [bad])
    assert "AUDIT_ERROR" in audit_raw(call(GOOD)).ids


def test_cross_call_replay_flagged_once_on_later_call():
    a = call(GOOD, call_id="A", customer="U9")
    b = call(GOOD, call_id="B", customer="U9")
    other = call(GOOD, call_id="C", customer="U10")   # same key, different customer: legitimate
    res = {r.call_id: r for r in audit_many([b, other, a]).results}
    assert "DUPLICATE_SIDE_EFFECT" not in res["A"].ids and "DUPLICATE_SIDE_EFFECT" not in res["C"].ids
    assert "DUPLICATE_SIDE_EFFECT" in res["B"].ids


def test_audit_output_never_contains_pii():
    """Spoken/typed PII found in transcripts must not be echoed into audit evidence."""
    from voiceaudit.pii import find_pii
    calls, truth = generate_calls(3000, seed=21, fault_rate=0.5)
    run = audit_many(calls)
    pii_calls = {cid for cid, t in truth.items() if "PII_EGRESS" in t["labels"]}
    assert pii_calls
    for r in run.results:
        for v in r.violations:
            assert find_pii(v.evidence) == set(), v.evidence
    raw = {c["call_id"]: c for c in calls}
    blob = json.dumps([r.to_dict() for r in run.results])
    for cid in list(pii_calls)[:50]:
        for t in raw[cid]["turns"]:
            if t["speaker"] == "agent" and find_pii(t["text"]):
                digits = "".join(ch for ch in t["text"] if ch.isdigit())
                assert len(digits) < 6 or digits not in blob.replace(" ", "")


def test_review_queue_contains_every_critical_and_is_reproducible(dataset):
    calls, _ = dataset
    run = audit_many(calls)
    q1, q2 = build_review_queue(run.results), build_review_queue(run.results)
    assert q1 == q2
    queued = {x["call_id"] for x in q1}
    for r in run.results:
        if any(v.severity in ("CRITICAL", "HIGH") for v in r.violations):
            assert r.call_id in queued


def test_report_html_escapes_untrusted_text(tmp_path):
    from voiceaudit.config import DEFAULT_POLICY
    from voiceaudit.report import write_outputs
    evil = [A("Hello <script>alert(1)</script> police arrest you."), C("x")]
    run = audit_many([call(evil)])
    write_outputs(run, str(tmp_path), DEFAULT_POLICY)
    page = (tmp_path / "report.html").read_text()
    assert "<script" not in page and "&gt;alert" in page
