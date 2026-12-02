"""Discover stage on real code, plus a hand-graded evaluation.

    # Scan a folder (a cloned repository, a config directory, ...)
    python -m pqcmigrate.scan path/to/repo --out scans/repo            # rules + ML + Claude
    python -m pqcmigrate.scan path/to/repo --out scans/repo --no-llm   # offline

    # Build a labelling sheet: a stratified random sample of candidate lines,
    # each with the rule, ML and Claude predictions side by side
    python -m pqcmigrate.scan path/to/repo --out scans/repo --eval-sample 30

    # Add Claude's column to sheets built offline (needs ANTHROPIC_API_KEY)
    python -m pqcmigrate.scan --claude-fill scans/*/review_sheet.csv

    # Fill the `truth` column of scans/repo/review_sheet.csv, then grade
    python -m pqcmigrate.scan --grade scans/repo/review_sheet.csv [more sheets...]

Truth labels: RSA, ECC, DH, SAFE or none. A line counts as a use only when code
or configuration actually names/uses that algorithm; prose in comments and
docstrings, and unrelated words ("key", "sign", "exchange"), are `none`.

Strata (every candidate line falls in exactly one):
  rule      a rule matched
  ml_pos    no rule; classifier says crypto with confidence >= threshold
  unsure    no rule; classifier confidence < threshold
  ml_neg    no rule; classifier says `none` with confidence >= threshold
Each sampled line carries weight = stratum size / sample size, so precision
and recall are estimates for the whole candidate set, not just the sample.
"""
from __future__ import annotations

import argparse
import csv
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

from .discover import (DEFAULT_EXCLUDE, LABEL_INFO, MAX_FILE_BYTES, SCAN_EXT, CryptoLineClassifier, Finding,
                       _looks_crypto, rule_label, save_findings, to_cbom)
from .synth import make_line_corpus

VULN = {"RSA", "ECC", "DH"}
THRESHOLD = 0.45


def _candidates(root: Path, exclude: set[str]) -> list[tuple[str, str, str | None]]:
    """(location, line, rule_label) for every line a rule matches or that looks crypto-related."""
    out = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if (not path.is_file() or any(p in exclude for p in rel.parts) or path.suffix not in SCAN_EXT
                or path.stat().st_size > MAX_FILE_BYTES):
            continue
        if "tests" in exclude and (path.name.startswith("test_") or "_test." in path.name):
            continue  # excluding tests also skips test files kept next to code (Go, Python)
        for i, line in enumerate(path.read_text(errors="ignore").splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            r = rule_label(line)
            if r or _looks_crypto(line):
                out.append((f"{rel.as_posix()}:{i}", line[:160], r))
    return out


def _classify(cands, clf):
    preds = clf.predict([c[1] for c in cands]) if cands else []
    rows = []
    for (loc, line, r), (p, conf) in zip(cands, preds):
        if r:
            stratum = "rule"
        elif conf < THRESHOLD:
            stratum = "unsure"
        else:
            stratum = "ml_neg" if p == "none" else "ml_pos"
        rows.append({"location": loc, "snippet": line, "rule": r or "none", "ml": p, "ml_conf": round(conf, 3),
                     "stratum": stratum})
    return rows


def _claude(rows, reviewer):
    if not reviewer or not rows:
        return
    for row, (_, _, _, lab, conf) in zip(rows, reviewer.classify([("x", r["location"], r["snippet"]) for r in rows])):
        row["claude"], row["claude_conf"] = lab, conf


def scan(root: str, out: str, use_llm: bool, exclude: set[str], max_llm_lines: int,
         eval_sample: int = 0, seed: int = 0, verify: bool = True) -> dict:
    """Scan a folder. With Claude on, it reviews unsure lines and (verify=True) also
    double-checks every rule/ML hit, dropping hits it judges are not real uses."""
    root_p, out_p = Path(root).resolve(), Path(out)
    out_p.mkdir(parents=True, exist_ok=True)
    clf = CryptoLineClassifier().fit(*make_line_corpus(150, seed=seed))
    reviewer = None
    if use_llm:
        from .llm import ClaudeReviewer
        reviewer = ClaudeReviewer()

    rows = _classify(_candidates(root_p, exclude), clf)
    strata = Counter(r["stratum"] for r in rows)

    order = {"rule": 0, "ml_pos": 1, "unsure": 2}  # verify hits first, then unsure lines, until the cap
    to_claude = sorted((r for r in rows if r["stratum"] == "unsure" or (verify and r["stratum"] in ("rule", "ml_pos"))),
                       key=lambda r: order[r["stratum"]])
    capped = to_claude[:max_llm_lines]
    _claude(capped, reviewer)

    findings = []
    for r in rows:
        if "claude" in r:
            lab, method, conf = r["claude"], f"{'rule' if r['stratum'] == 'rule' else 'ml'}+claude", r["claude_conf"]
        elif r["stratum"] == "rule":
            lab, method, conf = r["rule"], "rule", 1.0
        elif r["stratum"] == "ml_pos":
            lab, method, conf = r["ml"], "ml", r["ml_conf"]
        else:
            continue
        if lab != "none":
            algo, usage = LABEL_INFO[lab]
            findings.append(Finding(root_p.name, r["location"], r["snippet"], lab, algo, usage, method, conf))
    save_findings(findings, out_p / "findings.json")
    (out_p / "cbom.json").write_text(json.dumps(to_cbom(findings), indent=2))

    summary = {"target": root_p.name, "candidate_lines": len(rows), "strata": dict(strata),
               "findings": len(findings), "by_label": dict(Counter(f.label for f in findings)),
               "by_method": dict(Counter(f.method for f in findings)),
               "sent_to_claude": len(capped) if reviewer else 0, "claude_capped": len(to_claude) > len(capped),
               "llm_calls": reviewer.calls if reviewer else 0}

    if eval_sample:
        rng = random.Random(seed)
        by = defaultdict(list)
        for r in rows:
            by[r["stratum"]].append(r)
        sample = []
        for st, rs in sorted(by.items()):
            pick = rng.sample(rs, min(eval_sample, len(rs)))
            for r in pick:
                sample.append({**{k: r[k] for k in ("location", "stratum", "snippet", "rule", "ml", "ml_conf")},
                               "weight": round(len(rs) / len(pick), 3)})
        missing = [s for s in sample if not any(s["location"] == r["location"] and "claude" in r for r in rows)]
        _claude(missing, reviewer)
        lookup = {r["location"]: r.get("claude") for r in rows if "claude" in r}
        for s in sample:
            s["claude"] = s.get("claude") or lookup.get(s["location"], "")
        with (out_p / "review_sheet.csv").open("w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=["location", "stratum", "weight", "rule", "ml", "ml_conf", "claude",
                                               "snippet", "truth", "note"], extrasaction="ignore")
            w.writeheader()
            for s in sample:
                w.writerow({**s, "truth": "", "note": ""})
        summary["eval_sample"] = len(sample)
        summary["llm_calls"] = reviewer.calls if reviewer else 0

    (out_p / "scan_summary.json").write_text(json.dumps(summary, indent=2))
    return summary


def claude_fill(sheets: list[str]) -> None:
    """Add Claude's prediction to every row of existing review sheets (keeps your truth labels)."""
    from .llm import ClaudeReviewer

    reviewer = ClaudeReviewer()
    for sh in sheets:
        rows = list(csv.DictReader(open(sh)))
        fields = list(rows[0].keys())
        _claude(rows, reviewer)
        with open(sh, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
        print(f"{sh}: {len(rows)} rows classified by Claude")


# ------------------------------------------------------------------ grading

def _pred(row, config) -> str:
    rule, ml, conf, cl = row["rule"], row["ml"], float(row["ml_conf"]), row.get("claude") or "none"
    st = row["stratum"]
    if config == "rules":
        return rule
    if config == "rules+ml":
        return rule if st == "rule" else (ml if st == "ml_pos" else "none")
    if config == "rules+ml+claude_review":  # Claude only on unsure lines
        return rule if st == "rule" else (ml if st == "ml_pos" else (cl if st == "unsure" else "none"))
    if config == "rules+ml+claude_verify":  # Claude has the final say on every hit and unsure line
        return "none" if st == "ml_neg" else cl
    raise ValueError(config)


CONFIGS = ["rules", "rules+ml", "rules+ml+claude_review", "rules+ml+claude_verify"]


def grade(sheets: list[str]) -> dict:
    rows = []
    for sh in sheets:
        rows += list(csv.DictReader(open(sh)))
    out = _grade_rows(rows)
    if len(sheets) > 1:
        out["per_sheet"] = {sh: _grade_rows(list(csv.DictReader(open(sh)))) for sh in sheets}
    return out


def _grade_rows(rows: list[dict]) -> dict:
    todo = [r["location"] for r in rows if not r["truth"].strip()]
    if todo:
        raise SystemExit(f"{len(todo)} rows have no `truth` yet (first: {todo[0]})")
    out = {"labelled_lines": len(rows), "true_uses_in_sample": sum(r["truth"].strip().upper() in VULN for r in rows)}
    has_claude = any((r.get("claude") or "").strip() for r in rows)
    for c in CONFIGS:
        if "claude" in c and not has_claude:
            out[c] = "not run (add Claude's column with --claude-fill)"
            continue
        tp = fp = fn = 0.0
        fam_ok = fam_n = 0.0
        for r in rows:
            w = float(r["weight"])
            t = r["truth"].strip().upper()
            p = (_pred(r, c) or "none").upper()
            tv, pv = t in VULN, p in VULN
            tp += w * (tv and pv)
            fp += w * (pv and not tv)
            fn += w * (tv and not pv)
            if tv and pv:
                fam_n += w
                fam_ok += w * (t == p)
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        out[c] = {"precision": round(prec, 3), "recall": round(rec, 3),
                  "f1": round(2 * prec * rec / (prec + rec), 3) if prec + rec else 0.0,
                  "algorithm_family_correct": round(fam_ok / fam_n, 3) if fam_n else None,
                  "est_true_positives": round(tp), "est_false_alarms": round(fp), "est_missed": round(fn)}
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", nargs="?", help="folder to scan")
    ap.add_argument("--out", default="scan_out")
    ap.add_argument("--no-llm", action="store_true")
    ap.add_argument("--no-verify", action="store_true", help="Claude reviews unsure lines only, not every hit")
    ap.add_argument("--exclude", default="", help="extra folder names to skip, comma-separated (e.g. tests,docs)")
    ap.add_argument("--max-llm-lines", type=int, default=2000, help="cap on lines sent to Claude")
    ap.add_argument("--eval-sample", type=int, default=0, help="lines per stratum for the labelling sheet")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--claude-fill", nargs="+", metavar="REVIEW_SHEET",
                    help="add Claude's prediction to existing review sheets")
    ap.add_argument("--grade", nargs="+", metavar="REVIEW_SHEET", help="grade filled-in review sheets")
    a = ap.parse_args()
    from . import load_dotenv
    load_dotenv()
    from . import expand_globs
    if a.claude_fill:
        claude_fill(expand_globs(a.claude_fill))
        return
    if a.grade:
        print(json.dumps(grade(expand_globs(a.grade)), indent=2))
        return
    if not a.path:
        ap.error("give a folder to scan, or --grade")
    from .llm import credentials_available
    exclude = DEFAULT_EXCLUDE | {x for x in a.exclude.split(",") if x}
    use_llm = not a.no_llm and credentials_available()
    print(json.dumps(scan(a.path, a.out, use_llm, exclude, a.max_llm_lines, a.eval_sample, a.seed,
                          not a.no_verify), indent=2))


if __name__ == "__main__":
    main()
