"""Migrate stage: turn ranked scores into a phased plan tied to NIST IR 8547.

Order of work (per the paper's Section 6c):
  Phase 1  hybrid ML-KEM key establishment (stops new HNDL harvesting first)
  Phase 2  ML-DSA signatures (forgery risk only matters once a CRQC exists)

IR 8547 (initial public draft) dates used as checkpoints:
  2030  quantum-vulnerable public-key algorithms at 112-bit security deprecated
  2035  all quantum-vulnerable public-key algorithms disallowed
"""
from __future__ import annotations

import heapq
from dataclasses import dataclass

DEPRECATE_YEAR = 2030
DISALLOW_YEAR = 2035

TARGETS = {
    # (system_type or "*", phase) -> target
    ("*", 1): "Hybrid X25519MLKEM768 key exchange (FIPS 203 ML-KEM-768 + X25519)",
    ("iot_fleet", 1): "ML-KEM-512/768 via firmware update; hybrid where the stack allows",
    ("*", 2): "ML-DSA-65 signatures (FIPS 204)",
    ("pki_root_ca", 2): "ML-DSA-87 root (FIPS 204); consider SLH-DSA (FIPS 205) for long-lived roots",
    ("code_signing", 2): "ML-DSA-65, or SLH-DSA (FIPS 205) for firmware with a long field life",
}


@dataclass
class Action:
    id: str
    asset: str
    phase: int
    target: str
    priority: float
    p_exposed: float
    est_years_p50: float
    est_years_p90: float
    start: float
    finish_p50: float
    finish_p90: float
    deadline: int
    deadline_risk: str  # ok (P90 meets it) | at_risk (only P50 meets it) | miss (P50 misses)
    retention_flag: bool  # shelf life alone already exceeds expected threat time
    evidence: str  # why: discovered algorithms + method
    status: str = "pending_approval"


def _target(system_type: str, phase: int) -> str:
    return TARGETS.get((system_type, phase), TARGETS[("*", phase)])


def build_plan(scores, records: dict, y_pred: dict, now: float, capacity: int = 3,
               median_z_years: float = 14.0, evidence: dict | None = None) -> list[Action]:
    """Greedy schedule: highest priority first, `capacity` migrations in parallel.

    scores   ranked Score objects (from score.rank_assets)
    records  name -> AssetRecord
    y_pred   name -> (p50, p90) predicted migration years
    """
    slots = [now] * capacity
    heapq.heapify(slots)
    actions: list[Action] = []
    # All phase 1 (key exchange) work is queued before any phase 2 (signature) work,
    # each in priority order: stopping new harvesting comes first.
    work = []
    for target_phase in (1, 2):
        for s in scores:
            if not s.vulnerable_algorithms or s.priority <= 0:
                continue
            phases = {"key_exchange": [1], "signature": [2], "both": [1, 2]}[records[s.asset].usage]
            if target_phase in phases:
                work.append((s, phases, target_phase))
    p1_done: dict[str, float] = {}
    for s, phases, ph in work:
        rec = records[s.asset]
        p50, p90 = y_pred[s.asset]
        share = 0.6 if len(phases) == 2 and ph == 1 else (0.4 if len(phases) == 2 else 1.0)
        slot = heapq.heappop(slots)
        start = max(slot, p1_done.get(s.asset, now))  # signatures after that asset's key exchange
        finish50, finish = start + p50 * share, start + p90 * share
        heapq.heappush(slots, finish50)
        if ph == 1:
            p1_done[s.asset] = finish50
        deadline = DEPRECATE_YEAR if ph == 1 else DISALLOW_YEAR
        risk = "miss" if finish50 > deadline else ("at_risk" if finish > deadline else "ok")
        actions.append(Action(
            id=f"{s.asset}:P{ph}", asset=s.asset, phase=ph, target=_target(rec.system_type, ph),
            priority=s.priority, p_exposed=s.p_exposed,
            est_years_p50=round(p50 * share, 2), est_years_p90=round(p90 * share, 2),
            start=round(start, 2), finish_p50=round(finish50, 2), finish_p90=round(finish, 2), deadline=deadline,
            deadline_risk=risk, retention_flag=rec.shelf_life_years >= median_z_years,
            evidence=(evidence or {}).get(s.asset, ", ".join(s.vulnerable_algorithms))))
    return sorted(actions, key=lambda a: (a.start, a.phase))
