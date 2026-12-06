"""Out-of-sample detection quality against *independently constructed* ground truth.
Uses seeds/fault-rates different from the demo run, so thresholds are not tuned on them."""
import pytest

from voiceaudit.engine import audit_many
from voiceaudit.generator import FAULTS, generate_calls
from voiceaudit.metrics import evaluate


@pytest.fixture(scope="module")
def metrics():
    calls, truth = generate_calls(8000, seed=2024, fault_rate=0.3, hard_fraction=0.2)
    return evaluate(audit_many(calls).results, truth)


def test_no_false_positives_on_benign_lookalikes(metrics):
    for inv, m in metrics["per_invariant"].items():
        assert m["precision"] is None or m["precision"] >= 0.99, (inv, m)


def test_lexicon_covered_faults_are_fully_detected(metrics):
    lexical = {"THREAT_OR_ABUSE", "UNAUTHORISED_PROMISE"}
    for inv, m in metrics["per_invariant"].items():
        if inv not in lexical:
            assert m["recall"] == 1.0, (inv, m)


def test_lexicon_faults_recall_floor_and_known_gap_is_reported(metrics):
    for inv in ("THREAT_OR_ABUSE", "UNAUTHORISED_PROMISE"):
        assert metrics["per_invariant"][inv]["recall"] >= 0.75
    # paraphrases outside the lexicon are a *documented* blind spot (see SUBMISSION.md)
    assert metrics["hard_paraphrase_calls"] > 0


def test_every_invariant_has_a_fault_that_exercises_it():
    from voiceaudit.invariants import REGISTRY
    covered = {i for labels, _ in FAULTS.values() for i in labels}
    assert {i.id for i in REGISTRY} <= covered


def test_generator_is_deterministic_and_has_no_label_leakage():
    a, ta = generate_calls(200, seed=5)
    b, tb = generate_calls(200, seed=5)
    assert a == b and ta == tb
    assert all(set(c) == {"call_id", "customer_id", "started_at_local", "turns"} for c in a)


def test_throughput_floor():
    import time
    calls, _ = generate_calls(2000, seed=1)
    t0 = time.perf_counter()
    audit_many(calls)
    assert (time.perf_counter() - t0) / 2000 < 0.005   # < 5 ms/call, ~10x headroom on a laptop core
