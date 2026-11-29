"""Govern stage: human approval, tamper-evident audit log, NIST AI RMF model card.

Rules enforced in code:
  * No migration action is executable until a named human approves it.
  * Findings that came only from the LLM are marked and cannot be bulk-approved.
  * Every AI output and every human decision is appended to a hash-chained log,
    so later edits to the log are detectable.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.prev = "0" * 64
        if self.path.exists():
            lines = self.path.read_text().splitlines()
            if lines:
                self.prev = json.loads(lines[-1])["hash"]

    def append(self, event: str, **data) -> dict:
        rec = {"ts": time.time(), "event": event, "data": data, "prev": self.prev}
        rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest()
        with self.path.open("a") as f:
            f.write(json.dumps(rec, default=str) + "\n")
        self.prev = rec["hash"]
        return rec

    @staticmethod
    def verify(path: str | Path) -> bool:
        prev = "0" * 64
        for line in Path(path).read_text().splitlines():
            rec = json.loads(line)
            h = rec.pop("hash")
            if rec["prev"] != prev:
                return False
            if hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest() != h:
                return False
            prev = h
        return True


class ApprovalQueue:
    def __init__(self, actions, log: AuditLog):
        self.actions = {a.id: a for a in actions}
        self.log = log
        for a in actions:
            log.append("ai_recommendation", action=a.id, target=a.target, priority=a.priority,
                       evidence=a.evidence)

    def decide(self, action_id: str, reviewer: str, approve: bool, note: str = "") -> None:
        if not reviewer:
            raise ValueError("A named human reviewer is required")
        a = self.actions[action_id]
        a.status = "approved" if approve else "rejected"
        self.log.append("human_decision", action=action_id, reviewer=reviewer, approved=approve, note=note)

    def bulk_approve(self, reviewer: str, min_priority: float, note: str = "") -> list[str]:
        done = []
        for a in self.actions.values():
            if a.status == "pending_approval" and a.priority >= min_priority and "llm" not in a.evidence:
                self.decide(a.id, reviewer, True, note or f"bulk >= {min_priority}")
                done.append(a.id)
        return done

    def executable(self) -> list:
        return [a for a in self.actions.values() if a.status == "approved"]


def model_card(metrics: dict, config: dict) -> dict:
    """Model card organised by the four NIST AI RMF 1.0 functions."""
    return {
        "name": "AI-assisted post-quantum migration model",
        "intended_use": "Decision support for prioritising PQC migration. Not an autonomous change agent.",
        "out_of_scope": ["Protecting data already harvested", "Proving absence of vulnerable crypto",
                         "Choosing algorithms outside NIST FIPS 203/204/205"],
        "ai_rmf": {
            "GOVERN": ["Named human approves every action (ApprovalQueue)",
                       "Hash-chained audit log of AI outputs and human decisions",
                       "LLM findings cannot be bulk-approved"],
            "MAP": ["Context: HNDL threat to public-key crypto; Mosca x + y > z",
                    "Known limits: synthetic training data; threat timeline is expert opinion",
                    "Impact of errors: missed asset = unmanaged exposure; false alarm = wasted effort"],
            "MEASURE": metrics,
            "MANAGE": ["Conservative P90 migration estimate used for scoring",
                       "Low-confidence classifier output routed to LLM or human",
                       "Re-run continuously; threat timeline is a swappable input",
                       "Crypto-agility: targets are config, not code"],
        },
        "config": config,
    }
