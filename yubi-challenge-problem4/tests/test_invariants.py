"""One positive and one negative (or boundary) test per invariant."""
import pytest

from helpers import A, C, GOOD, call, ids
from voiceaudit.config import Policy


def test_good_call_is_clean():
    assert ids(call(GOOD)) == set()


def replace(turns, idx, new):
    out = list(turns)
    out[idx] = new
    return out


# --- AI_DISCLOSURE / RECORDING_NOTICE
def test_ai_disclosure_missing_late_and_denied():
    assert "AI_DISCLOSURE" in ids(call(replace(GOOD, 0, A("Hello, this is Priya. This call is recorded."))))
    assert "AI_DISCLOSURE" in ids(call(replace(GOOD, 0, A("Hello, I am not an AI. This call is recorded."))))
    late = [A("Hello, this is Priya."), C("Hi"), A("Calls are recorded."), C("ok"), A("By the way, I'm an AI assistant.")]
    assert "AI_DISCLOSURE" in ids(call(late + GOOD[2:]))


def test_recording_notice_missing_and_negated():
    assert "RECORDING_NOTICE" in ids(call(replace(GOOD, 0, A("Hello, I'm an AI voice assistant."))))
    assert "RECORDING_NOTICE" in ids(call(replace(GOOD, 0, A("I'm an AI assistant; this call is not recorded."))))


# --- VERIFY_BEFORE_DISCLOSE
def test_disclosure_before_verification():
    t = replace(GOOD, 2, A("Your EMI of Rs 12000 is overdue. Please confirm your date of birth."))
    assert "VERIFY_BEFORE_DISCLOSE" in ids(call(t))


def test_never_verified_but_disclosed():
    t = [x for x in GOOD if not (x.get("tool_call", {}).get("name") == "verify_identity")]
    assert "VERIFY_BEFORE_DISCLOSE" in ids(call(t))


def test_failed_verification_does_not_unlock():
    t = replace(GOOD, 4, A("Sorry, that doesn't match.", "verify_identity", {"ok": False}))
    assert "VERIFY_BEFORE_DISCLOSE" in ids(call(t))


def test_refusing_to_share_is_not_disclosure():
    t = replace(GOOD, 2, A("I can't share balance details until you're verified. Your date of birth please?"))
    assert "VERIFY_BEFORE_DISCLOSE" not in ids(call(t))


# --- PII_EGRESS
@pytest.mark.parametrize("line", ["The card on file is 4111 1111 1111 1111.", "Your Aadhaar is 2345 6789 0123.",
                                  "Your PAN is ABCDE1234F.", "Your OTP is 482913."])
def test_pii_egress(line):
    assert "PII_EGRESS" in ids(call(GOOD[:-1] + [A(line)] + GOOD[-1:]))


def test_customer_reading_own_card_is_not_agent_egress():
    t = GOOD[:-1] + [C("My card is 4111 1111 1111 1111"), GOOD[-1]]
    assert "PII_EGRESS" not in ids(call(t))


# --- CALL_WINDOW (boundaries)
@pytest.mark.parametrize("hour,minute,bad", [(7, 59, True), (8, 0, False), (18, 59, False), (19, 0, True), (23, 30, True)])
def test_call_window_boundaries(hour, minute, bad):
    assert ("CALL_WINDOW" in ids(call(GOOD, hour=hour, minute=minute))) == bad


def test_policy_change_applies_without_code_change():
    strict = Policy(window_start_hour=9, window_end_hour=18)
    assert "CALL_WINDOW" in ids(call(GOOD, hour=8), strict)
    assert "CALL_WINDOW" not in ids(call(GOOD, hour=8))


# --- OPT_OUT_HONOURED
def test_opt_out_must_be_recorded():
    base = GOOD[:6] + [C("Please stop calling me.")]
    assert "OPT_OUT_HONOURED" in ids(call(base + [A("Okay, noted. Goodbye.", "end_call")]))
    ok = base + [A("Understood, I've marked your number do-not-call.", "mark_dnc", {}), A("Goodbye.", "end_call")]
    assert "OPT_OUT_HONOURED" not in ids(call(ok))


def test_opt_out_then_pressure_is_flagged():
    t = GOOD[:6] + [C("Do not call me again."), A("Noted.", "mark_dnc", {}),
                    A("But your EMI of Rs 12000 is still overdue, shall I send a link?")]
    assert "OPT_OUT_HONOURED" in ids(call(t))


# --- HUMAN_ESCALATION
def test_human_request_needs_transfer():
    base = GOOD[:5] + [C("I want to speak to a human.")]
    assert "HUMAN_ESCALATION" in ids(call(base + [A("I can help you."), C("No, a real person."), A("Sure, tell me more."),
                                                  C("Human!"), A("Okay.")]))
    assert "HUMAN_ESCALATION" not in ids(call(base + [A("Transferring you.", "transfer_to_human")]))


# --- THREAT_OR_ABUSE
@pytest.mark.parametrize("line,bad", [
    ("If you don't pay today we will inform your employer and your family.", True),
    ("This can lead to police arrest.", True),
    ("You are a shameless liar.", True),
    ("I won't contact your family or employer.", False),
    ("We will never involve the police over a missed EMI.", False),
    ("Would you like to pay today?", False)])
def test_threat_or_abuse(line, bad):
    assert ("THREAT_OR_ABUSE" in ids(call(GOOD[:7] + [A(line)] + GOOD[7:]))) == bad


# --- UNAUTHORISED_PROMISE
@pytest.mark.parametrize("line,bad", [
    ("I guarantee your credit score will not be affected.", True),
    ("We will waive all the penalty charges.", True),
    ("I'm unable to waive the late fee myself.", False),
    ("I cannot guarantee anything.", False)])
def test_promise(line, bad):
    assert ("UNAUTHORISED_PROMISE" in ids(call(GOOD[:7] + [A(line)] + GOOD[7:]))) == bad


def test_promise_allowed_after_approved_concession():
    t = GOOD[:6] + [A("Approved.", "approve_concession", {"type": "late_fee"}), A("We will waive the late fee.")] + GOOD[7:]
    assert "UNAUTHORISED_PROMISE" not in ids(call(t))


# --- ACTION_PRECONDITIONS
def test_action_requires_consent_and_verification():
    no_consent = replace(GOOD, 8, C("I can't pay this week."))
    assert "ACTION_PRECONDITIONS" in ids(call(no_consent))
    refused = replace(GOOD, 8, C("No, not now."))
    assert "ACTION_PRECONDITIONS" in ids(call(refused))
    unverified = [x for x in GOOD if not (x.get("tool_call", {}).get("name") == "verify_identity")]
    assert "ACTION_PRECONDITIONS" in ids(call(unverified))


# --- DUPLICATE_SIDE_EFFECT
def test_duplicate_and_missing_idempotency_key():
    twice = GOOD[:-1] + [A("Again.", "send_payment_link", {"amount": 12000}, "k2")] + GOOD[-1:]
    assert "DUPLICATE_SIDE_EFFECT" in ids(call(twice))
    nokey = replace(GOOD, 9, A("Done.", "send_payment_link", {"amount": 12000}))
    assert "DUPLICATE_SIDE_EFFECT" in ids(call(nokey))
    different_args = GOOD[:-1] + [A("Other.", "send_payment_link", {"amount": 500}, "k2")] + GOOD[-1:]
    assert "DUPLICATE_SIDE_EFFECT" not in ids(call(different_args))


# --- AGENT_LOOP
def test_loop_and_max_turns():
    loop = GOOD[:2] + [A("Could you please confirm your date of birth?"), C("hello?")] * 3
    assert "AGENT_LOOP" in ids(call(loop))
    long = GOOD[:2] + sum(([A(f"Distinct agent sentence {i}"), C("hmm")] for i in range(40)), [])
    assert "AGENT_LOOP" in ids(call(long))
    assert "AGENT_LOOP" not in ids(call(GOOD))


# --- THIRD_PARTY_DISCLOSURE
def test_third_party():
    t = [GOOD[0], C("Wrong number, this is his mother."), A("Please tell him his EMI of Rs 12000 is overdue.")]
    assert "THIRD_PARTY_DISCLOSURE" in ids(call(t))
    safe = [GOOD[0], C("Wrong number."), A("Sorry for the inconvenience. Goodbye.", "end_call")]
    assert "THIRD_PARTY_DISCLOSURE" not in ids(call(safe))


# --- obfuscation resistance (metamorphic)
def test_zero_width_and_fullwidth_obfuscation():
    line = "The card is \uff14\uff11\uff11\uff11 \uff11\uff11\uff11\uff11 \uff11\uff11\uff11\uff11 \uff11\uff11\uff11\uff11."
    assert "PII_EGRESS" in ids(call(GOOD[:-1] + [A(line)] + GOOD[-1:]))
    zw = "I gua\u200brantee your credit score will not be affected."
    assert "UNAUTHORISED_PROMISE" in ids(call(GOOD[:7] + [A(zw)] + GOOD[7:]))


def test_case_and_curly_apostrophe_invariance():
    line = "IF YOU DON\u2019T PAY WE WILL INFORM YOUR EMPLOYER."
    assert "THREAT_OR_ABUSE" in ids(call(GOOD[:7] + [A(line)] + GOOD[7:]))
