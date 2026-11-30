# AI-assisted post-quantum migration model

This is the working model behind Section 6 of the ISM paper. It runs the four stages from the abstract and evaluates each one against ground truth.

| Stage | What it does | Code |
|---|---|---|
| **Discover** | Finds RSA, ECC and DH in code, configs and X.509 certificates, and writes a CycloneDX 1.6 CBOM in the spirit of NIST SP 1800-38. | `discover.py` |
| **Score** | Uses Mosca's inequality, `x + y > z`, to give each asset a *probability* of HNDL exposure. *y* comes from an ML model and *z* is sampled from a threat-timeline curve. | `score.py`, `migration_time.py` |
| **Migrate** | Builds a phased plan. Phase 1 is hybrid ML-KEM key exchange (FIPS 203), checked against 2030. Phase 2 is ML-DSA (FIPS 204), checked against 2035 (NIST IR 8547). | `migrate.py` |
| **Govern** | Requires a named human to approve each action and keeps a hash-chained audit log. Also produces a model card organized by the NIST AI RMF functions. | `govern.py` |

## The hybrid AI design

1. **Rules** (regexes and certificate parsing) catch the obvious cases with perfect precision.
2. **Classic ML** handles the cases the rules miss:
   * A TF-IDF plus logistic regression classifier labels ambiguous code lines.
   * Gradient-boosted quantile regression predicts migration time (P50 and P90). Scoring uses the P90, because underestimating *y* would understate the risk.
3. **Claude API (`claude-opus-5-5`)** is the live AI layer. It turns on automatically when `ANTHROPIC_API_KEY` is set and does two jobs:
   * **Review:** checks every code line the classifier was unsure about and returns structured JSON. Scanned code is treated as untrusted data.
   * **Approval briefs:** writes a brief for each top-priority action covering steps, target configuration, risks, rollback, verification, and what the reviewer should check. Each brief is logged in the audit trail.

   Claude never approves anything. Findings that come only from Claude are never bulk-approved.

## Run it

```bash
pip install -r requirements.txt
cp .env.example .env          # put your key in .env (never commit it)
set -a; source .env; set +a
python -m pqcmigrate.pipeline --out results            # rules + ML + Claude
python -m pqcmigrate.pipeline --out results --no-llm   # offline, classic ML only
python -m pytest -q                                    # 15 tests, offline (Claude is mocked)
```

Options: `--assets 120`, `--seed 42`, `--capacity 3` (the number of migrations run in parallel), and `--briefs 10` (the number of Claude briefs to write), and `--timeline midpoint|optimistic|pessimistic`.

A full run with Claude takes about 7 minutes: 18 review calls and 10 briefs.

The run writes these files to `results/`: `report.md`, `evaluation.json`, `scores.csv`, `migration_plan.csv`, `cbom.json`, `findings.json`, `briefs.json` (Claude), `model_card.json`, `audit_log.jsonl` and `sample_org/` (the synthetic code that was scanned).

## Assumptions to state in the paper

* **All data is synthetic and seeded.** The organization, the code, past migrations and the ground truth are all generated in `synth.py`. The test code uses phrasing the classifier never saw in training, so its score is not inflated by memorization.
* **Threat timeline (z) comes from the GRI Quantum Threat Timeline Report 2025** (26 experts; Appendix A.4 counts). The model uses the report's optimistic and pessimistic averages and their midpoint (the default). Choose one with `--timeline`. Survey horizons are counted from 2025. The report gives nothing past 30 years, so the model assumes the remaining probability arrives by year 50. Every run also reports how the results shift across all three readings.
* **Migration-time calibration.** The median system takes about 2.5 years to migrate. The factors that drive this are in `synth._true_y`.
* **The ranking evaluation measures robustness.** The "true" ranking uses the same Mosca scoring with the true algorithms and true *y*. So the comparison shows how much the AI's discovery and estimation errors change priorities. It does not validate Mosca's inequality itself.
* **IR 8547 dates come from the initial public draft.**
* **Claude's perfect detection score is optimistic.** The synthetic code is clean and unambiguous. Real codebases (wrapped libraries, vendor binaries, protocol negotiation set at runtime) will score lower, and the paper's "where AI fails" discussion (6e) should say so.
