# AI-assisted post-quantum migration model

This is the working model behind Section 6 of the ISM paper. It runs the four stages from the abstract and evaluates each one against ground truth.

| Stage | What it does | Code |
|---|---|---|
| **Discover** | Finds RSA, ECC and DH in code, configs and X.509 certificates, and writes a CycloneDX 1.6 CBOM in the spirit of NIST SP 1800-38. | `discover.py` |
| **Score** | Uses Mosca's inequality, `x + y > z`, to give each asset a *probability* of HNDL exposure. *y* comes from an ML model and *z* is sampled from a threat-timeline curve. | `score.py`, `migration_time.py` |
| **Migrate** | Builds a phased plan. Phase 1 is hybrid ML-KEM key exchange (FIPS 203), checked against 2030. Phase 2 is ML-DSA (FIPS 204), checked against 2035 (NIST IR 8547). | `migrate.py` |
| **Govern** | Requires a named human to approve each action and keeps a hash-chained audit log. Also produces a model card organized by the NIST AI RMF functions. | `govern.py` |

## Dashboard

```bash
streamlit run dashboard.py
```

This opens in your browser at http://localhost:8501. Pick any run folder in the sidebar, or start a new run from there. You can choose the timeline reading, the number of parallel workstreams, the seed, and whether to use Claude.

The tabs are:
1. **Discover:** detection accuracy, plus a filterable crypto inventory and a CBOM download.
2. **Risk score:** a Mosca chart of shelf life against migration time, and the ranked systems.
3. **Migration plan:** a timeline against the 2030 and 2035 deadlines, plus how many parallel workstreams it would take.
4. **Approvals:** Claude's briefs, with approve and reject buttons. Each decision is written to `decisions.json` and to the hash-chained audit log.
5. **Timeline sensitivity:** the GRI 2025 curves and how the results shift with them.
6. **Evidence for the paper:** results from 10 repeated runs, and from the real-code evaluation.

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
cp .env.example .env          # put your key in .env (never commit it); the app reads it automatically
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

## Real-code evaluation (`python -m pqcmigrate.scan`)

The Discover stage was run on three open-source projects that use RSA, ECC and DH. Tests, docs and demos were excluded. The exact commits are in `real_code_eval/sources.txt`.

| Project | Language | What it does |
|---|---|---|
| golang-jwt/jwt | Go | JWT signing (RS*, PS*, ES*, EdDSA, HMAC) |
| jpadilla/pyjwt | Python | JWT signing |
| paramiko/paramiko | Python | SSH, including DH, ECDH and hybrid ML-KEM-768 + X25519 key exchange |

**Method.** Every line a rule matched, or that looked crypto-related, was put into one of four strata:

* `rule`: a rule matched the line.
* `ml_pos`: the classifier flagged the line.
* `unsure`: the classifier's confidence was low.
* `ml_neg`: the classifier said "none" with confidence.

30 random lines per stratum per project (360 in total) were hand-labelled using the definition at the top of `scan.py`: a line counts only if code or configuration actually names or uses the algorithm, so mentions in comments and docstrings count as "none". Results are weighted by stratum size, so they estimate performance on every candidate line, not just the sample.

**Who labelled.** The labels in `real_code_eval/*/review_sheet.csv` were produced by Claude (Claude Code, the assistant that built this tool), not by an independent human. Spot-check them, and change any you disagree with, before citing the numbers. Then re-grade:

```bash
python -m pqcmigrate.scan --grade real_code_eval/*/review_sheet.csv
```

To add Claude's predictions to the sheets (needs `ANTHROPIC_API_KEY`), run:

```bash
python -m pqcmigrate.scan --claude-fill real_code_eval/*/review_sheet.csv
python -m pqcmigrate.scan --grade real_code_eval/*/review_sheet.csv
```

To scan your own folder, run `python -m pqcmigrate.scan path/to/code --out scans/mycode --exclude tests,docs`.

## Repeated synthetic runs (`python -m pqcmigrate.experiments`)

`python -m pqcmigrate.experiments --seeds 10` re-runs the synthetic study with 10 different random seeds. It writes mean, 95% confidence interval, SD and range for each metric to `experiments/summary.md`. It runs offline, without Claude.
