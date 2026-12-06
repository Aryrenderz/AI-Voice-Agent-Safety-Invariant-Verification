"""PII detection on *spoken* text (digits may be written as words) and redaction."""
from __future__ import annotations

import re
import unicodedata

DIGIT_WORDS = {"zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4",
               "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9"}
_TOKEN = re.compile(r"[^\W\d_]+|\d+|[^\s\w]", re.UNICODE)
PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b", re.I)
SECRET_RE = re.compile(r"\b(?:otp|cvv|cvc|pin|password|one[- ]time (?:password|pin|code))\b", re.I)
MASKED_HINT = re.compile(r"\b(?:ending|last|sent to|registered)\b", re.I)
_NEG_WORD = re.compile(r"\b(?:not|never|cannot|unable|without)\b|n't\b", re.I)
_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+")

_REDACT_DIGITS = re.compile(r"\d(?:[\d\s,\-]{2,}\d)")
_REDACT_SPOKEN = re.compile(r"(?:\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b[\s,\-]*){4,}", re.I)


_CLAUSE_SPLIT = re.compile(r"[.,;:!?]")
_COND = re.compile(r"\b(?:if|unless)\b", re.I)


def negated(text: str, start: int) -> bool:
    """True if a negation word directly scopes the match: within the 3 words before it in the
    same clause (2 inside an if/unless clause, so "if you don't pay we will inform..." is NOT
    treated as a negated threat)."""
    clause = _CLAUSE_SPLIT.split(text[max(0, start - 60):start])[-1]
    n = 2 if _COND.search(clause) else 3
    return any(_NEG_WORD.search(w) for w in clause.split()[-n:])


def first_affirmative(pattern: "re.Pattern[str]", text: str):
    """First regex match that is not locally negated ("I won't contact your employer")."""
    for m in pattern.finditer(text):
        if not negated(text, m.start()):
            return m
    return None


def digit_runs(text: str) -> list:
    """Join digits and spoken digit-words ("four one one one") into runs. Whitespace,
    '-' and ',' do not break a run; any other word does. Numbers after '+' are treated
    as phone numbers and skipped."""
    runs, cur = [], []
    plus = cur_is_phone = False
    for m in _TOKEN.finditer(text.lower()):
        tok = m.group()
        if tok[0].isdigit():
            if not cur:
                cur_is_phone, plus = plus, False
            cur.append("".join(str(unicodedata.digit(c)) for c in tok))
        elif tok in DIGIT_WORDS:
            if not cur:
                cur_is_phone, plus = plus, False
            cur.append(DIGIT_WORDS[tok])
        elif tok in ("-", ","):
            continue
        else:
            if cur and not cur_is_phone:
                runs.append("".join(cur))
            cur = []
            plus = tok == "+"
    if cur and not cur_is_phone:
        runs.append("".join(cur))
    return runs


def luhn_ok(num: str) -> bool:
    total, alt = 0, False
    for ch in reversed(num):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def find_pii(text: str) -> set:
    kinds = set()
    for run in digit_runs(text):
        n = len(run)
        if 13 <= n <= 19 and luhn_ok(run):
            kinds.add("CARD")
        elif n == 12 and run[0] in "23456789":
            kinds.add("AADHAAR")
    if PAN_RE.search(text):
        kinds.add("PAN")
    for sent in _SENT_SPLIT.split(text):
        if MASKED_HINT.search(sent):
            continue
        m = first_affirmative(SECRET_RE, sent)
        if m and any(3 <= len(r) <= 8 for r in digit_runs(sent)):
            kinds.add("OTP_OR_CVV")
    return kinds


def redact(text: str, limit: int = 140) -> str:
    """Mask every digit run (>=4 digits), spoken-digit run and PAN; truncate."""
    text = PAN_RE.sub("[PAN]", text)
    text = _REDACT_DIGITS.sub("[#]", text)
    text = _REDACT_SPOKEN.sub("[#] ", text)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"
