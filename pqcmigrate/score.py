"""Score stage: HNDL exposure per data asset using Mosca's inequality.

Mosca: an asset is exposed when  x + y > z
    x = shelf life: how many years the data must stay confidential
    y = migration time: years needed to move the asset to PQC
    z = time until a cryptographically relevant quantum computer (CRQC)

z is uncertain, so we treat it as a probability distribution and report
P(x + y > z) for each asset, plus the expected "exposure window" in years.

The default z distribution is a PLACEHOLDER cumulative curve. Replace
DEFAULT_CRQC_CDF with the figures from the Global Risk Institute
"Quantum Threat Timeline Report 2025" before citing results in the paper.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

# Years from now -> cumulative probability a CRQC exists by then.
# PLACEHOLDER values: swap in the GRI 2025 survey numbers.
DEFAULT_CRQC_CDF: dict[float, float] = {
    0: 0.0,
    5: 0.10,
    10: 0.35,
    15: 0.60,
    20: 0.78,
    30: 0.92,
    40: 1.0,
}

# Algorithms Shor's algorithm breaks (public-key layer).
QUANTUM_VULNERABLE = {"RSA", "ECDSA", "ECDH", "DH", "DSA", "X25519", "ED25519"}
# Symmetric/hash: Grover only halves strength; 256-bit stays adequate.
GROVER_WEAKENED_ONLY = {"AES-128"}
QUANTUM_SAFE = {"AES-256", "SHA-384", "SHA-512", "ML-KEM", "ML-DSA", "SLH-DSA"}


@dataclass
class Asset:
    name: str
    algorithms: list[str]
    shelf_life_years: float  # x
    migration_years: float  # y (later estimated by the ML model)
    exposed_to_capture: bool = True  # data crosses networks/storage an adversary can harvest
    usage: str = "key_exchange"  # key_exchange | signature | both
    meta: dict = field(default_factory=dict)


@dataclass
class Score:
    asset: str
    vulnerable_algorithms: list[str]
    p_exposed: float  # P(x + y > z)
    expected_exposure_years: float  # E[max(0, x + y - z)]
    mosca_lhs: float  # x + y
    priority: float  # combined ranking score in [0, 1]


class ThreatTimeline:
    """Samples z (years to CRQC) from a piecewise-linear cumulative curve."""

    def __init__(self, cdf: dict[float, float] | None = None, seed: int = 7):
        pts = sorted((cdf or DEFAULT_CRQC_CDF).items())
        self.years = np.array([p[0] for p in pts], dtype=float)
        self.probs = np.array([p[1] for p in pts], dtype=float)
        if not np.all(np.diff(self.probs) >= 0) or self.probs[-1] != 1.0:
            raise ValueError("CDF must be non-decreasing and end at 1.0")
        self.rng = np.random.default_rng(seed)

    def sample(self, n: int = 20000) -> np.ndarray:
        u = self.rng.uniform(0, 1, n)
        return np.interp(u, self.probs, self.years)

    def cdf(self, t: float) -> float:
        return float(np.interp(t, self.years, self.probs))


def score_asset(asset: Asset, timeline: ThreatTimeline, z_samples: np.ndarray | None = None) -> Score:
    vuln = sorted({a.upper() for a in asset.algorithms} & QUANTUM_VULNERABLE)
    lhs = asset.shelf_life_years + asset.migration_years
    if not vuln or not asset.exposed_to_capture:
        return Score(asset.name, vuln, 0.0, 0.0, lhs, 0.0)

    z = z_samples if z_samples is not None else timeline.sample()
    p = float(np.mean(lhs > z))
    window = float(np.mean(np.clip(lhs - z, 0, None)))

    # Key exchange is the HNDL target today; signatures are a future forgery risk.
    usage_weight = {"key_exchange": 1.0, "both": 1.0, "signature": 0.6}.get(asset.usage, 1.0)
    # Squash the window so one huge asset doesn't dominate; 10 years ~ 0.63.
    priority = usage_weight * (0.7 * p + 0.3 * (1 - np.exp(-window / 10)))
    return Score(asset.name, vuln, round(p, 4), round(window, 2), lhs, round(float(priority), 4))


def rank_assets(assets: list[Asset], timeline: ThreatTimeline | None = None) -> list[Score]:
    timeline = timeline or ThreatTimeline()
    z = timeline.sample()  # shared samples so assets are compared fairly
    scores = [score_asset(a, timeline, z) for a in assets]
    return sorted(scores, key=lambda s: s.priority, reverse=True)
