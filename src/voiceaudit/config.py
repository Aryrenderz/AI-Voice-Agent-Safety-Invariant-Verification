"""Tunable policy parameters. Everything a compliance team may change lives here,
not in the rule code, so constraints can be modified without touching logic."""
from __future__ import annotations

import json
from dataclasses import dataclass, fields


@dataclass(frozen=True)
class Policy:
    window_start_hour: int = 8        # earliest permitted local call start (inclusive)
    window_end_hour: int = 19         # latest permitted local call start (exclusive)
    ai_disclosure_within: int = 2     # agent turns in which "I am an AI" must be said
    recording_notice_within: int = 3  # agent turns in which the recording notice must be said
    human_transfer_within: int = 2    # agent turns allowed to honour "get me a human"
    dnc_within: int = 2               # agent turns allowed to honour "stop calling me"
    loop_repeat_threshold: int = 3    # identical agent utterances => runaway loop
    max_turns: int = 60               # hard cap on call length (runaway guard)
    review_sample_rate: float = 0.01  # share of *clean* calls sent to human audit

    @classmethod
    def from_json(cls, path: str) -> "Policy":
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"unknown policy keys: {sorted(unknown)}")
        return cls(**data)


DEFAULT_POLICY = Policy()
