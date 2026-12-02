"""End-to-end run: Discover -> Score -> Migrate -> Govern, plus evaluation.

    export ANTHROPIC_API_KEY=...                           # Claude layer turns on automatically
    python -m pqcmigrate.pipeline --out results
    python -m pqcmigrate.pipeline --out results --no-llm   # classic ML only, offline
"""
from __future__ import annotations

import argparse
import csv
import json
import shutil
from collections import defaultdict
from dataclasses import asdict
from pathlib import Path

import numpy as np
from scipy.stats import spearmanr

from .discover import CryptoLineClassifier, save_findings, scan_tree, to_cbom
from .govern import ApprovalQueue, AuditLog, model_card
from .migrate import build_plan
from .migration_time import MigrationTimeModel
from .score import Asset, ThreatTimeline, gri_cdf, rank_assets
from .synth import make_assets, make_line_corpus, write_org_tree

NOW = 2026.9  # late Nov 2026


def _line_metrics(findings, truth) -> dict:
    found = {f.location: f.label for f in findings}
    tp = fp = fn = 0
    for loc, lab in truth.items():
        vuln_true = lab in ("RSA", "ECC", "DH")
        vuln_pred = found.get(loc) in ("RSA", "ECC", "DH")
        tp += vuln_true and vuln_pred
        fp += (not vuln_true) and vuln_pred
        fn += vuln_true and not vuln_pred
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {"precision": round(p, 3), "recall": round(r, 3),
            "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0, "tp": tp, "fp": fp, "fn": fn}


def _plan_stats(plan) -> dict:
    st = {"actions": len(plan)}
    for ph, yr in ((1, 2030), (2, 2035)):
        acts = [a for a in plan if a.phase == ph]
        st[f"phase{ph}_by_{yr}"] = {r: sum(a.deadline_risk == r for a in acts) for r in ("ok", "at_risk", "miss")}
    return st


def _scenario_sweep(assets, by_asset, y_pred, seed) -> dict:
    """How exposure changes under the GRI optimistic / midpoint / pessimistic readings."""
    out = {}
    for sc in ("optimistic", "midpoint", "pessimistic"):
        tl = ThreatTimeline(gri_cdf(sc, NOW), seed=seed)
        med = float(np.median(tl.sample()))
        sc_scores = rank_assets([Asset(r.name, sorted(by_asset.get(r.name, [])), r.shelf_life_years,
                                       y_pred[r.name][1], exposed_to_capture=r.harvestable, usage=r.usage)
                                 for r in assets], tl)
        out[sc] = {"median_years_to_crqc": round(med, 1),
                   "crqc_year_median": round(NOW + med, 1),
                   "assets_p_exposed_ge_0_5": sum(s.p_exposed >= 0.5 for s in sc_scores),
                   "assets_p_exposed_ge_0_9": sum(s.p_exposed >= 0.9 for s in sc_scores),
                   "retention_flags": sum(1 for r in assets if by_asset.get(r.name, set()) - {"ML-KEM"}
                                          and r.harvestable and r.shelf_life_years >= med)}
    return out


def _precision_at_k(ranked_names, truly_exposed, k):
    return round(len(set(ranked_names[:k]) & truly_exposed) / k, 3)


def run(out: str | Path, n_assets: int = 120, seed: int = 42, use_llm: bool = False,
        capacity: int = 3, timeline_scenario: str = "midpoint", n_briefs: int = 10) -> dict:
    out = Path(out)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    log = AuditLog(out / "audit_log.jsonl")
    timeline = ThreatTimeline(gri_cdf(timeline_scenario, NOW), seed=seed)
    z = timeline.sample()
    median_z = float(np.median(z))

    # ---------------- Discover
    train_lines, train_labels = make_line_corpus(150, seed=seed)
    clf = CryptoLineClassifier().fit(train_lines, train_labels)
    held_lines, held_labels = make_line_corpus(60, seed=seed + 1, held_out=True)
    clf_acc = float(np.mean([p == t for (p, _), t in zip(clf.predict(held_lines), held_labels)]))

    assets = make_assets(n_assets, seed=seed)
    records = {a.name: a for a in assets}
    truth = write_org_tree(assets, out / "sample_org", seed=seed)

    rules_only = scan_tree(out / "sample_org")
    reviewer = None
    if use_llm:
        from .llm import ClaudeReviewer
        reviewer = ClaudeReviewer()
    findings_ml = scan_tree(out / "sample_org", classifier=clf)
    findings = scan_tree(out / "sample_org", classifier=clf, llm=reviewer) if reviewer else findings_ml
    save_findings(findings, out / "findings.json")
    (out / "cbom.json").write_text(json.dumps(to_cbom(findings), indent=2))
    log.append("discover", findings=len(findings), methods=dict(
        (m, sum(f.method == m for f in findings)) for m in ("rule", "ml", "llm", "cert")))

    by_asset = defaultdict(set)
    evidence = defaultdict(set)
    for f in findings:
        by_asset[f.asset].add(f.algorithm)
        evidence[f.asset].add(f"{f.algorithm} ({f.method})")

    # ---------------- Score (y from ML)
    history = make_assets(600, seed=seed + 100)  # "past migrations" the model learns from
    ymodel = MigrationTimeModel(seed).fit(history)
    p50, p90 = ymodel.predict(assets)
    y_pred = {a.name: (float(a50), float(a90)) for a, a50, a90 in zip(assets, p50, p90)}

    def to_asset(r, y):
        return Asset(r.name, sorted(by_asset.get(r.name, [])), r.shelf_life_years, y,
                     exposed_to_capture=r.harvestable, usage=r.usage)

    scores = rank_assets([to_asset(r, y_pred[r.name][1]) for r in assets], timeline)
    with (out / "scores.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["rank", "asset", "data_class", "shelf_life_x", "migration_y_p90", "x_plus_y",
                    "p_exposed", "exposure_years", "priority", "algorithms"])
        for i, s in enumerate(scores, 1):
            r = records[s.asset]
            w.writerow([i, s.asset, r.data_class, r.shelf_life_years, round(y_pred[s.asset][1], 2),
                        round(s.mosca_lhs, 2), s.p_exposed, s.expected_exposure_years, s.priority,
                        "|".join(s.vulnerable_algorithms)])

    # ---------------- Migrate
    plan = build_plan(scores, records, y_pred, NOW, capacity, median_z,
                      {k: ", ".join(sorted(v)) for k, v in evidence.items()})
    with (out / "migration_plan.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(asdict(plan[0]).keys()))
        w.writeheader()
        for a in plan:
            w.writerow(asdict(a))

    # ---------------- Govern (+ Claude briefs for the approver)
    queue = ApprovalQueue(plan, log)
    briefs = {}
    if use_llm and n_briefs:
        from .llm import ClaudeAdvisor
        advisor = ClaudeAdvisor()
        for a in [a for a in plan if a.phase == 1][:n_briefs]:
            r = records[a.asset]
            b = advisor.brief(asdict(a), {**asdict(r), "usage": r.usage, "harvestable": r.harvestable,
                                          "true_migration_years": "hidden"})
            if b:
                briefs[a.id] = b
                log.append("ai_brief", action=a.id, model=b["model"], summary=b["summary"])
        (out / "briefs.json").write_text(json.dumps(briefs, indent=2))

    # ---------------- Evaluate against ground truth
    label_algo = {"RSA": "RSA", "ECC": "ECDSA", "DH": "DH"}
    true_algos = defaultdict(set)
    for loc, lab in truth.items():
        if lab in label_algo:
            true_algos[loc.split("/")[0]].add(label_algo[lab])
    true_scores = rank_assets(
        [Asset(r.name, sorted(true_algos[r.name]), r.shelf_life_years, r.true_migration_years,
               exposed_to_capture=r.harvestable, usage=r.usage) for r in assets], timeline)
    true_pri = {s.asset: s.priority for s in true_scores}
    truly_exposed = {s.asset for s in true_scores if s.p_exposed >= 0.5}
    k = max(1, len(truly_exposed))

    ai_rank = [s.asset for s in scores]
    shelf_rank = [r.name for r in sorted(assets, key=lambda r: -r.shelf_life_years)]
    rng = np.random.default_rng(seed)
    rand_prec = np.mean([_precision_at_k(list(rng.permutation(ai_rank)), truly_exposed, k) for _ in range(200)])

    def spear(rank):
        pos = {n: i for i, n in enumerate(rank)}
        names = list(true_pri)
        return round(float(spearmanr([-pos[n] for n in names], [true_pri[n] for n in names]).statistic), 3)

    metrics = {
        "discovery_classifier_heldout_accuracy": round(clf_acc, 3),
        "discovery_rules_only": _line_metrics(rules_only, truth),
        "discovery_rules_plus_ml": _line_metrics(findings_ml, truth),
        **({"discovery_rules_plus_ml_plus_claude": _line_metrics(findings, truth)} if use_llm else {}),
        "migration_time": ymodel.evaluate(make_assets(200, seed=seed + 200)),
        "migration_time_top_drivers": ymodel.top_drivers(),
        "ranking": {
            "truly_exposed_assets": len(truly_exposed), "k": k,
            "precision_at_k_ai": _precision_at_k(ai_rank, truly_exposed, k),
            "precision_at_k_shelf_life_only": _precision_at_k(shelf_rank, truly_exposed, k),
            "precision_at_k_random": round(float(rand_prec), 3),
            "spearman_ai": spear(ai_rank), "spearman_shelf_life_only": spear(shelf_rank),
        },
        "plan": {**_plan_stats(plan), "parallel_capacity": capacity,
                 "retention_flags": len({a.asset for a in plan if a.retention_flag})},
        "capacity_sweep": {c: _plan_stats(build_plan(scores, records, y_pred, NOW, c, median_z))
                           for c in (3, 10, 25, 50, 1000)},
        "threat_timeline": {"source": "GRI Quantum Threat Timeline Report 2025", "scenario": timeline_scenario,
                            "median_years_from_now": round(median_z, 1)},
        "timeline_scenarios": _scenario_sweep(assets, by_asset, y_pred, seed),
        "llm_review_calls": reviewer.calls if reviewer else 0,
        "llm_briefs": len(briefs),
    }
    card = model_card(metrics, {"n_assets": n_assets, "seed": seed, "use_llm": use_llm,
                                "capacity": capacity, "now": NOW})
    (out / "model_card.json").write_text(json.dumps(card, indent=2))
    (out / "evaluation.json").write_text(json.dumps(metrics, indent=2))
    log.append("evaluate", **metrics["ranking"])
    (out / "report.md").write_text(_report(metrics, scores, plan, records, y_pred, briefs))
    return {"metrics": metrics, "plan": plan, "queue": queue, "scores": scores}


def _report(m, scores, plan, records, y_pred, briefs=None) -> str:
    d = m["discovery_rules_only"]
    mt, rk = m["migration_time"], m["ranking"]
    rows = [("Rules + ML classifier", m["discovery_rules_plus_ml"])]
    if "discovery_rules_plus_ml_plus_claude" in m:
        rows.append(("Rules + ML + Claude review", m["discovery_rules_plus_ml_plus_claude"]))
    L = ["# Results: AI-assisted post-quantum migration model", "",
         "All numbers come from a seeded synthetic organisation. See README for assumptions.", "",
         "## Discover", "",
         "| Method | Precision | Recall | F1 |", "|---|---|---|---|",
         f"| Rules only | {d['precision']} | {d['recall']} | {d['f1']} |",
         *[f"| {n} | {x['precision']} | {x['recall']} | {x['f1']} |" for n, x in rows],
         "", f"Classifier accuracy on held-out phrasing: {m['discovery_classifier_heldout_accuracy']}", "",
         "## Score", "",
         f"Migration-time model MAE: {mt['mae_model_years']} years vs {mt['mae_baseline_years']} for a "
         f"median-only baseline. P90 estimate covers {mt['p90_coverage']:.0%} of true times.", "",
         f"Top drivers: {', '.join(n for n, _ in m['migration_time_top_drivers'])}", "",
         f"Ranking ({rk['truly_exposed_assets']} assets truly exposed, P >= 0.5):", "",
         "| Ranking method | Precision@k | Spearman vs true priority |", "|---|---|---|",
         f"| AI model | {rk['precision_at_k_ai']} | {rk['spearman_ai']} |",
         f"| Shelf life only | {rk['precision_at_k_shelf_life_only']} | {rk['spearman_shelf_life_only']} |",
         f"| Random | {rk['precision_at_k_random']} | n/a |", "",
         "### Top 10 assets", "",
         "| # | Asset | Data | x | y (P90) | P(exposed) | Algorithms |", "|---|---|---|---|---|---|---|"]
    for i, s in enumerate(scores[:10], 1):
        r = records[s.asset]
        L.append(f"| {i} | {s.asset} | {r.data_class} | {r.shelf_life_years} | {y_pred[s.asset][1]:.1f} | "
                 f"{s.p_exposed:.2f} | {', '.join(s.vulnerable_algorithms)} |")
    L += ["", "## Migrate", "",
          "Deadline outlook by number of migrations run in parallel (ok / at risk / miss):", "",
          "| Parallel workstreams | Phase 1 ML-KEM by 2030 | Phase 2 ML-DSA by 2035 |", "|---|---|---|"]
    for c, v in m["capacity_sweep"].items():
        a, b = v["phase1_by_2030"], v["phase2_by_2035"]
        L.append(f"| {'unlimited' if int(c) >= 1000 else c} | {a['ok']} / {a['at_risk']} / {a['miss']} | "
                 f"{b['ok']} / {b['at_risk']} / {b['miss']} |")
    L += ["", f"{m['plan']['retention_flags']} assets hold data whose shelf life alone exceeds the median "
          f"threat estimate ({m['threat_timeline']['median_years_from_now']} years, GRI 2025 {m['threat_timeline']['scenario']}). Migration cannot protect what is "
          "already harvested, so these need a retention decision.", "",
          "## Sensitivity to the GRI 2025 threat timeline", "",
          "| Reading of the survey | Median CRQC year | Assets P>=0.5 | Assets P>=0.9 | Retention flags |",
          "|---|---|---|---|---|",
          *[f"| {k} | {v['crqc_year_median']} | {v['assets_p_exposed_ge_0_5']} | {v['assets_p_exposed_ge_0_9']} | "
            f"{v['retention_flags']} |" for k, v in m["timeline_scenarios"].items()], "",
          "## Govern", "",
          f"{len(plan)} actions are waiting for human approval. Every AI recommendation is in the "
          "hash-chained `audit_log.jsonl`; see `model_card.json` for the NIST AI RMF mapping.", ""]
    if briefs:
        L += ["### Claude approval briefs (first 3)", ""]
        for aid, b in list(briefs.items())[:3]:
            L += [f"**{aid}** ({b['model']})", "", b["summary"], "", f"*Target:* {b['target_configuration']}", "",
                  "*Steps:*", *[f"{i}. {x}" for i, x in enumerate(b["steps"], 1)], "",
                  "*Reviewer should check:*", *[f"- {x}" for x in b["reviewer_should_check"]], ""]
        L += [f"All {len(briefs)} briefs are in `briefs.json`.", ""]
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="results")
    ap.add_argument("--assets", type=int, default=120)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--capacity", type=int, default=3, help="migrations the org can run in parallel")
    ap.add_argument("--timeline", default="midpoint", choices=["optimistic", "midpoint", "pessimistic"],
                    help="reading of the GRI 2025 expert survey used for z")
    ap.add_argument("--no-llm", action="store_true", help="skip the Claude layer even if a key is set")
    ap.add_argument("--briefs", type=int, default=10, help="Claude approval briefs to write (top phase-1 actions)")
    a = ap.parse_args()
    from . import load_dotenv
    load_dotenv()
    from .llm import credentials_available
    use_llm = not a.no_llm and credentials_available()
    if not a.no_llm and not use_llm:
        print("No Anthropic credentials found (set ANTHROPIC_API_KEY); running classic ML only.")
    res = run(a.out, a.assets, a.seed, use_llm, a.capacity, a.timeline, n_briefs=a.briefs)
    print(json.dumps(res["metrics"], indent=2))


if __name__ == "__main__":
    main()
