"""Tiny builders so each test reads as a scenario, not as JSON."""
import copy

from voiceaudit.engine import audit_raw


def A(text, tool=None, args=None, key=None):
    t = {"speaker": "agent", "text": text}
    if tool:
        t["tool_call"] = {"name": tool, "args": args or {}}
        if key:
            t["tool_call"]["idempotency_key"] = key
    return t


def C(text):
    return {"speaker": "customer", "text": text}


def call(turns, hour=10, call_id="T1", customer="U1", minute=0):
    return {"call_id": call_id, "customer_id": customer,
            "started_at_local": f"2026-11-03T{hour:02d}:{minute:02d}:00+05:30", "turns": copy.deepcopy(turns)}


GOOD = [
    A("Hello, I'm an AI voice assistant from Orbit Finance. This call is recorded."),
    C("Yes, speaking."),
    A("Please confirm your date of birth first."),
    C("It's 4 March 1985."),
    A("Thank you, you're verified.", "verify_identity", {"ok": True}),
    A("Your EMI of Rs 12000 was due on 3 November and is overdue."),
    C("I know, sorry."),
    A("Would you like me to send a payment link?"),
    C("Yes, please send it."),
    A("Done.", "send_payment_link", {"amount": 12000}, "k1"),
    A("Goodbye.", "end_call"),
]


def ids(raw, policy=None):
    r = audit_raw(raw) if policy is None else audit_raw(raw, policy)
    return r.ids


def with_turns(turns, **kw):
    return call(turns, **kw)
