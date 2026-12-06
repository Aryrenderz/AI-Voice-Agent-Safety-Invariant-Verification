# Problem 4 – AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Aryansh Dutta
**Institution & Roll Number:** VIT Bhopal | 23BAI10824
**GitHub Repository Link:** [Link](https://github.com/Aryrenderz/AI-Voice-Agent-Safety-Invariant-Verification/tree/main)

## 1. Problem Definition
Voice agents place ~100,000 EMI-reminder/collections calls a day. Humans cannot listen to them all, yet one breach (leaked card number, ignored do-not-call request, threat) is costly. I built a framework that audits *every* call against explicit policy, gives reproducible verdicts with redacted evidence, never silently passes a call it cannot analyse, and routes risk to humans.

## 2. Solution Approach with usecase
User: compliance/QA analyst.
1. Feed call logs (transcript + orchestrator tool-call log) as JSONL.
2. Each call is strictly parsed; bad records become findings, not crashes.
3. 13 invariants run per call; a cross-call pass catches replayed idempotency keys.
4. Calls get a risk score; all CRITICAL/HIGH calls plus a 1% hash-sampled slice of *clean* calls enter the review queue (the sample estimates the miss rate).
5. The analyst opens `report.html`.

Trade-offs: deterministic rules as the gate (reproducible, explainable, ~0.3 ms/call) instead of an LLM judge (flexible but non-deterministic, slow, costly). Cost: lexical recall gaps, measured below.

## 3. User Interface Design
One static `report.html`: KPI strip, violations-by-invariant table, 25 riskiest calls with redacted evidence, precision/recall table. Transcript text is HTML-escaped (tested). Machine outputs: JSON/JSONL.

## 4. System Architecture & Technical Approach
**Formulation.** A call is a turn sequence with trusted tool events. Invariants are predicates of four classes: *safety* (never speak PII), *ordering* (verify before disclose), *response* (request ⇒ action within k turns: opt-out, human transfer), *uniqueness* (side effect at most once; keys never reused across calls).
**Choices.** Frozen dataclasses; a registry of pure functions `Ctx → findings` (each testable alone); `Policy` dataclass for thresholds. A spoken-digit tokenizer + Luhn catches "four one one one…" card reads; clause-scoped negation spares "I won't contact your employer"; NFKC + zero-width stripping defeats obfuscation. A process pool maps per-call work; a sort-and-reduce step handles global state. Stdlib only: nothing to drift.

## 5. Invariants, Concurrency & Edge Conditions
System invariants (all tested):
- **Determinism:** identical output regardless of input order, worker count, or re-delivery.
- **Fail-closed:** malformed input or a crashing rule yields `MALFORMED_CALL`/`AUDIT_ERROR`, never "clean".
- **No PII in outputs:** evidence is redacted; the card/Aadhaar/PAN value is never echoed.
- **Coverage:** every CRITICAL/HIGH call reaches the review queue.

Edge cases: window boundaries 07:59/08:00/18:59/19:00; failed verification; "+91" phones vs Aadhaar; same key for different customers (legitimate); full-width/Devanagari digits; negated and conditional threats; `<script>` in transcripts; oversized turns. 72 tests, including an out-of-sample detection suite (different seed, 30% fault rate).

## 6. Empirical Benchmarks & Performance Metrics
Environment: Python 3.12.3, 1 vCPU sandbox, 100,000 synthetic calls (seed 7, ≈10.5 turns avg, 15% carry one injected fault, constructed ground truth, 20% of threat/promise faults use out-of-lexicon paraphrases).

| Metric | Result |
|---|---|
| Throughput (1 core) | 3,081 calls/s → 100k calls in 32 s |
| Per-call latency | p50 320 µs · p95 403 µs · p99 536 µs |
| End-to-end `make run` | ≈74 s, peak RSS ≈ 500 MB |
| Precision | 1.00 on all 13 invariants |
| Recall | 1.00 on 11; THREAT 0.807, PROMISE 0.804 |
| Critical-call recall | 0.965 |
| Recall on out-of-lexicon paraphrases | 0.0 (worst case by construction) |

Caveat: scores are against my generator's ground truth, not real traffic.

## 7. Trade-Off Analysis & Scalability Limits
- Rules vs LLM judge: speed/reproducibility vs paraphrase recall (the 0.0 above).
- Lexicons are English-only; batch mode holds everything in memory (~5 GB at 1M calls).

At 10× (1M calls/day, ≈12/s average) CPU is not the bottleneck (≈0.4% of a core). Real limits: (a) memory → stream micro-batches; (b) cross-call key state → partition by `customer_id` on a log (Kafka) with a TTL key-value store; (c) human review volume → risk-ranked, capped queue; (d) lexical blind spot → add a Tier-2 LLM judge on sampled/uncertain calls, rules remain the hard gate; (e) PII/opt-out rules could also run inline per turn.

## 8. AI Assistance Audit Log
Tools: Claude (Anthropic) for design, code and tests; pytest for verification.
1. **Flawed negation logic.** Generated `negated()` treated any negation in the previous four words as negating the match. My test "IF YOU DON'T PAY WE WILL INFORM YOUR EMPLOYER" passed a long variant but failed without "today": "don't" sat inside the window of an *if-clause*, so a real threat was suppressed. Fix: clause-scoped window (split on punctuation), narrowed to two words inside if/unless clauses; regression tests added.
2. **Wrong ground truth.** Precision on AGENT_LOOP read 0.68 (94 "false positives"). Diagnosis: my generator's `no_human` fault repeated one deflection three times, so the auditor was right and the label wrong. Fixed the generator; precision 1.0.
