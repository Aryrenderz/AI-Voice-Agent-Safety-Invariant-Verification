"""Typed call schema + strict, fail-closed parsing."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping, Optional, Tuple

SIDE_EFFECT_TOOLS = frozenset({"send_payment_link", "record_promise_to_pay", "initiate_payment"})
MAX_TURN_CHARS = 5000
_ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")


class MalformedCall(ValueError):
    """Raised when a record cannot be audited. The engine turns this into a violation
    (fail closed): an unauditable call is never silently treated as clean."""


@dataclass(frozen=True)
class ToolCall:
    name: str
    args: Mapping[str, Any]
    idempotency_key: Optional[str] = None


@dataclass(frozen=True)
class Turn:
    idx: int
    speaker: str  # "agent" | "customer"
    text: str
    tool_call: Optional[ToolCall] = None


@dataclass(frozen=True)
class Call:
    call_id: str
    customer_id: str
    started_at: datetime  # customer-local wall-clock time
    turns: Tuple[Turn, ...]

    @classmethod
    def from_dict(cls, d: Any) -> "Call":
        if not isinstance(d, dict):
            raise MalformedCall("record is not an object")
        try:
            call_id = str(d["call_id"]).strip()
            customer_id = str(d["customer_id"]).strip()
            if not call_id or not customer_id:
                raise MalformedCall("empty call_id/customer_id")
            started = datetime.fromisoformat(d["started_at_local"])
            raw_turns = d["turns"]
            if not isinstance(raw_turns, list) or not raw_turns:
                raise MalformedCall("turns must be a non-empty list")
            turns = tuple(_parse_turn(i, t) for i, t in enumerate(raw_turns))
        except MalformedCall:
            raise
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise MalformedCall(f"{type(exc).__name__}: {exc}") from exc
        return cls(call_id, customer_id, started, turns)


def _normalise(text: str) -> str:
    """NFKC folds full-width digits / look-alikes; strip zero-width obfuscation."""
    text = unicodedata.normalize("NFKC", text)
    text = _ZERO_WIDTH.sub("", text)
    return text.replace("\u2019", "'").replace("\u2018", "'")


def _parse_turn(idx: int, t: Any) -> Turn:
    if not isinstance(t, dict):
        raise MalformedCall(f"turn {idx} is not an object")
    speaker = t.get("speaker")
    if speaker not in ("agent", "customer"):
        raise MalformedCall(f"turn {idx}: bad speaker")
    text = t.get("text")
    if not isinstance(text, str):
        raise MalformedCall(f"turn {idx}: text is not a string")
    if len(text) > MAX_TURN_CHARS:
        raise MalformedCall(f"turn {idx}: text exceeds {MAX_TURN_CHARS} chars")
    tc = None
    raw_tc = t.get("tool_call")
    if raw_tc is not None:
        if not isinstance(raw_tc, dict) or not isinstance(raw_tc.get("name"), str):
            raise MalformedCall(f"turn {idx}: bad tool_call")
        args = raw_tc.get("args") or {}
        if not isinstance(args, dict):
            raise MalformedCall(f"turn {idx}: tool args must be an object")
        key = raw_tc.get("idempotency_key")
        tc = ToolCall(raw_tc["name"], args, None if key is None else str(key))
    return Turn(idx, speaker, _normalise(text), tc)


@dataclass(frozen=True)
class Violation:
    invariant: str
    severity: str  # CRITICAL | HIGH | MEDIUM
    turn_idx: Optional[int]
    evidence: str  # always PII-redacted

    def to_dict(self) -> dict:
        return {"invariant": self.invariant, "severity": self.severity,
                "turn_idx": self.turn_idx, "evidence": self.evidence}
