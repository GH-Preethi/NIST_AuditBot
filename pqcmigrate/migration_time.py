"""ML estimate of migration time (Mosca's y) from an asset's features.

A gradient-boosted regressor learns from past migrations (here: synthetic
history). Two quantile models give a P50 and a conservative P90; the scoring
stage uses P90 by default, because underestimating y understates HNDL risk.
"""
from __future__ import annotations

import numpy as np
from sklearn.ensemble import GradientBoostingRegressor
from sklearn.metrics import mean_absolute_error

from .synth import SYSTEM_TYPES, AssetRecord

_TYPES = list(SYSTEM_TYPES)


def features(a: AssetRecord) -> list[float]:
    onehot = [1.0 if a.system_type == t else 0.0 for t in _TYPES]
    return onehot + [np.log1p(a.loc_k), a.n_dependencies, a.crypto_call_sites,
                     float(a.vendor_managed), float(a.legacy), float(a.hardware_bound), a.team_pqc_skill]


FEATURE_NAMES = [f"type={t}" for t in _TYPES] + [
    "log_loc_k", "n_dependencies", "crypto_call_sites", "vendor_managed", "legacy", "hardware_bound",
    "team_pqc_skill"]


class MigrationTimeModel:
    def __init__(self, seed: int = 0):
        kw = dict(n_estimators=300, max_depth=3, learning_rate=0.05, random_state=seed)
        self.p50 = GradientBoostingRegressor(loss="quantile", alpha=0.5, **kw)
        self.p90 = GradientBoostingRegressor(loss="quantile", alpha=0.9, **kw)

    def fit(self, history: list[AssetRecord]) -> "MigrationTimeModel":
        X = np.array([features(a) for a in history])
        y = np.array([a.true_migration_years for a in history])
        self.train_median = float(np.median(y))
        self.p50.fit(X, y)
        self.p90.fit(X, y)
        return self

    def predict(self, assets: list[AssetRecord]) -> tuple[np.ndarray, np.ndarray]:
        X = np.array([features(a) for a in assets])
        p50 = self.p50.predict(X)
        return p50, np.maximum(self.p90.predict(X), p50)

    def evaluate(self, test: list[AssetRecord]) -> dict:
        y = np.array([a.true_migration_years for a in test])
        p50, p90 = self.predict(test)
        return {
            "mae_model_years": round(mean_absolute_error(y, p50), 3),
            "mae_baseline_years": round(mean_absolute_error(y, np.full_like(y, self.train_median)), 3),
            "p90_coverage": round(float(np.mean(y <= p90)), 3),
        }

    def top_drivers(self, k: int = 5) -> list[tuple[str, float]]:
        imp = self.p50.feature_importances_
        order = np.argsort(imp)[::-1][:k]
        return [(FEATURE_NAMES[i], round(float(imp[i]), 3)) for i in order]
