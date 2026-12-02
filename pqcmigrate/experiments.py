"""Repeat the synthetic experiment over many seeds and report mean ± 95% CI.

    python -m pqcmigrate.experiments --seeds 10 --out experiments

Each seed draws a new synthetic organisation, new training data and new
threat-timeline samples. Runs offline (no Claude), so it is free and the
numbers isolate the rules + classic-ML layers; Claude's effect is measured on
real code with `python -m pqcmigrate.scan`.
"""
from __future__ import annotations

import argparse
import csv
import json
import tempfile
from pathlib import Path

import numpy as np
from scipy import stats

from .pipeline import run

METRICS = {
    "Discover: rules-only recall": lambda m: m["discovery_rules_only"]["recall"],
    "Discover: rules+ML recall": lambda m: m["discovery_rules_plus_ml"]["recall"],
    "Discover: rules+ML precision": lambda m: m["discovery_rules_plus_ml"]["precision"],
    "Discover: classifier held-out accuracy": lambda m: m["discovery_classifier_heldout_accuracy"],
    "Score: migration-time MAE, model (years)": lambda m: m["migration_time"]["mae_model_years"],
    "Score: migration-time MAE, median baseline (years)": lambda m: m["migration_time"]["mae_baseline_years"],
    "Score: P90 coverage": lambda m: m["migration_time"]["p90_coverage"],
    "Score: precision@k, AI": lambda m: m["ranking"]["precision_at_k_ai"],
    "Score: precision@k, shelf life only": lambda m: m["ranking"]["precision_at_k_shelf_life_only"],
    "Score: precision@k, random": lambda m: m["ranking"]["precision_at_k_random"],
    "Score: Spearman, AI": lambda m: m["ranking"]["spearman_ai"],
    "Score: Spearman, shelf life only": lambda m: m["ranking"]["spearman_shelf_life_only"],
    "Migrate: phase-1 actions missing 2030 (3 workstreams)": lambda m: m["capacity_sweep"][3]["phase1_by_2030"]["miss"],
    "Migrate: phase-1 actions missing 2030 (50 workstreams)": lambda m: m["capacity_sweep"][50]["phase1_by_2030"]["miss"],
    "Migrate: phase-1 actions total": lambda m: sum(m["capacity_sweep"][3]["phase1_by_2030"].values()),
    "Timeline: assets P>=0.5, optimistic": lambda m: m["timeline_scenarios"]["optimistic"]["assets_p_exposed_ge_0_5"],
    "Timeline: assets P>=0.5, midpoint": lambda m: m["timeline_scenarios"]["midpoint"]["assets_p_exposed_ge_0_5"],
    "Timeline: assets P>=0.5, pessimistic": lambda m: m["timeline_scenarios"]["pessimistic"]["assets_p_exposed_ge_0_5"],
    "Timeline: retention flags, midpoint": lambda m: m["timeline_scenarios"]["midpoint"]["retention_flags"],
}


def summarise(values: list[float]) -> dict:
    a = np.array(values, dtype=float)
    n = len(a)
    mean, sd = float(a.mean()), float(a.std(ddof=1)) if n > 1 else 0.0
    half = float(stats.t.ppf(0.975, n - 1) * sd / np.sqrt(n)) if n > 1 else 0.0
    return {"mean": mean, "sd": sd, "ci95_low": mean - half, "ci95_high": mean + half, "min": float(a.min()),
            "max": float(a.max()), "n": n}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--first-seed", type=int, default=1)
    ap.add_argument("--assets", type=int, default=120)
    ap.add_argument("--out", default="experiments")
    a = ap.parse_args()
    from . import load_dotenv
    load_dotenv()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    per_seed = []
    for seed in range(a.first_seed, a.first_seed + a.seeds):
        with tempfile.TemporaryDirectory() as tmp:
            m = run(Path(tmp) / "r", n_assets=a.assets, seed=seed, use_llm=False)["metrics"]
        per_seed.append({"seed": seed, **{k: f(m) for k, f in METRICS.items()}})
        print(f"seed {seed} done", flush=True)

    with (out / "per_seed.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(per_seed[0]))
        w.writeheader()
        w.writerows(per_seed)
    summary = {k: summarise([r[k] for r in per_seed]) for k in METRICS}
    (out / "summary.json").write_text(json.dumps(summary, indent=2))

    def fmt(x, k):
        return f"{x:.1f}" if ("actions" in k or "assets" in k or "flags" in k or "years" in k) else f"{x:.3f}"

    lines = [f"# Synthetic experiment over {a.seeds} seeds ({a.assets} assets each, no Claude)", "",
             "| Metric | Mean | 95% CI | SD | Min–max |", "|---|---|---|---|---|"]
    for k, s in summary.items():
        lines.append(f"| {k} | {fmt(s['mean'], k)} | {fmt(s['ci95_low'], k)} – {fmt(s['ci95_high'], k)} | "
                     f"{fmt(s['sd'], k)} | {fmt(s['min'], k)} – {fmt(s['max'], k)} |")
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
