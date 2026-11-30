# Results: AI-assisted post-quantum migration model

All numbers come from a seeded synthetic organisation. See README for assumptions.

## Discover

| Method | Precision | Recall | F1 |
|---|---|---|---|
| Rules only | 1.0 | 0.617 | 0.763 |
| Rules + ML classifier | 1.0 | 0.879 | 0.935 |
| Rules + ML + Claude review | 1.0 | 1.0 | 1.0 |

Classifier accuracy on held-out phrasing: 0.817

## Score

Migration-time model MAE: 0.987 years vs 2.034 for a median-only baseline. P90 estimate covers 86% of true times.

Top drivers: n_dependencies, crypto_call_sites, log_loc_k, legacy, team_pqc_skill

Ranking (44 assets truly exposed, P >= 0.5):

| Ranking method | Precision@k | Spearman vs true priority |
|---|---|---|
| AI model | 0.955 | 0.968 |
| Shelf life only | 0.636 | 0.393 |
| Random | 0.363 | n/a |

### Top 10 assets

| # | Asset | Data | x | y (P90) | P(exposed) | Algorithms |
|---|---|---|---|---|---|---|
| 1 | mainframe_core-098 | health | 49.0 | 7.4 | 1.00 | DH, RSA |
| 2 | database-083 | health | 48.2 | 3.2 | 1.00 | RSA |
| 3 | backup_archive-054 | health | 47.6 | 1.4 | 1.00 | RSA |
| 4 | email_gateway-069 | health | 45.0 | 3.9 | 1.00 | ECDSA, RSA |
| 5 | email_gateway-053 | health | 44.1 | 3.3 | 1.00 | ECDSA, RSA |
| 6 | email_gateway-055 | health | 38.1 | 3.2 | 0.95 | ECDSA, RSA |
| 7 | vpn_gateway-022 | health | 34.7 | 6.4 | 0.95 | DH, ECDSA |
| 8 | vpn_gateway-011 | trade_secret | 37.9 | 2.5 | 0.95 | DH, ECDSA |
| 9 | mainframe_core-082 | health | 32.8 | 7.2 | 0.95 | DH, RSA |
| 10 | iot_fleet-080 | health | 29.7 | 7.9 | 0.93 | ECDSA |

## Migrate

Deadline outlook by number of migrations run in parallel (ok / at risk / miss):

| Parallel workstreams | Phase 1 ML-KEM by 2030 | Phase 2 ML-DSA by 2035 |
|---|---|---|
| 3 | 2 / 2 / 71 | 0 / 0 / 32 |
| 10 | 5 / 4 / 66 | 0 / 0 / 32 |
| 25 | 9 / 9 / 57 | 0 / 3 / 29 |
| 50 | 19 / 19 / 37 | 29 / 3 / 0 |
| unlimited | 32 / 22 / 21 | 29 / 3 / 0 |

33 assets hold data whose shelf life alone exceeds the median threat estimate (10.8 years, GRI 2025 midpoint). Migration cannot protect what is already harvested, so these need a retention decision.

## Sensitivity to the GRI 2025 threat timeline

| Reading of the survey | Median CRQC year | Assets P>=0.5 | Assets P>=0.9 | Retention flags |
|---|---|---|---|---|
| optimistic | 2035.3 | 50 | 21 | 42 |
| midpoint | 2037.7 | 46 | 13 | 33 |
| pessimistic | 2039.8 | 40 | 10 | 29 |

## Govern

107 actions are waiting for human approval. Every AI recommendation is in the hash-chained `audit_log.jsonl`; see `model_card.json` for the NIST AI RMF mapping.

### Claude approval briefs (first 3)

**mainframe_core-098:P1** (claude-opus-5-5)

Approve Phase 1 for mainframe_core-098: replace quantum-vulnerable key establishment (DH and RSA detected) with hybrid X25519MLKEM768 (FIPS 203 ML-KEM-768 + X25519). The asset holds health data with a 49-year shelf life, is harvestable and fully exposed (p_exposed=1.0), so recorded traffic is at harvest-now-decrypt-later risk today. Priority 0.9957. The estimated P50 finish is 2029.85, just inside the 2030 deprecation date. The P90 finish is 2031.32, which misses it. Status: at_risk.

*Target:* Key establishment: TLS 1.3 (or vendor equivalent) negotiating the X25519MLKEM768 hybrid group (ML-KEM-768 per FIPS 203 combined with X25519) as first preference. Classical fallback is permitted only temporarily, is logged, and is scheduled for removal before 2030. Static RSA key transport and finite-field DH are to be eliminated. Use a FIPS 140-3 validated module where available (must be verified with the vendor).

*Steps:*
1. Confirm the crypto inventory: verify the DH and RSA findings (rule/ML/LLM evidence) at all 39 call sites and classify each as key exchange, key transport or signature. Only key establishment is in scope for this phase.
2. Engage the vendor: obtain a written roadmap and version that supports X25519MLKEM768 (TLS 1.3 hybrid group / FIPS 203 implementation), plus its FIPS 140-3 validation status.
3. Map the 78 dependencies and peers to identify which clients and partners can negotiate the hybrid group, and decide the fallback policy for those that cannot.
4. Stand up a test environment and enable X25519MLKEM768 as the preferred group, keeping classical fallback during the transition.
5. Performance and compatibility test: measure handshake size and latency, check middlebox and MTU issues, and confirm interop with key peers.
6. Close the skill gap: train the team or contract PQC expertise before rollout.
7. Roll out in stages, starting with the highest-volume or most sensitive health-data channels, with monitoring of negotiated groups.
8. Set a date to retire classical-only key exchange and enforce it no later than 2030.
9. Raise a follow-on action to plan the signature/certificate migration (ML-DSA/SLH-DSA) for the RSA signature uses, which this phase does not cover.

*Reviewer should check:*
- Is the 2026.9 start realistic, or can it be pulled earlier given the 2030 deadline and the at_risk status?
- Has the vendor committed in writing to hybrid ML-KEM support and a delivery date?
- Have the DH and RSA findings been confirmed, and how many call sites are key establishment versus signatures?
- Is there a funded plan for the RSA signature migration (ML-DSA/SLH-DSA)?
- What fallback policy applies to peers that cannot do hybrid, and what is the cutoff date?
- Is skilled PQC support resourced, given the team skill score of 0.35?
- Have health-data regulatory and compliance stakeholders been informed of the residual harvest risk on past traffic?

**database-083:P1** (claude-opus-5-5)

Approve Phase 1 for database-083: replace RSA-based key establishment with hybrid X25519MLKEM768 (FIPS 203 ML-KEM-768 + X25519) on the database's key-exchange paths. The asset holds health data with a 48.2-year shelf life. It is harvestable, and exposure is assessed at p=1.0. Estimated effort is 2.88 years (p50) to 3.18 years (p90). Starting 2026.9, that gives a finish of 2029.78 (p50) or 2030.08 (p90), against a 2030 deadline. The schedule is at risk, with the p90 finish overrunning the deadline.

*Target:* Key establishment uses the hybrid X25519MLKEM768 group (ML-KEM-768 per FIPS 203 combined with X25519) on all database connections: client, replication, backup and admin. TLS 1.3 only for these channels. RSA key transport is disabled. Classical-only groups are permitted temporarily as a monitored fallback and removed before 2030. Authentication and signatures stay as they are for now, pending a later ML-DSA (FIPS 204) phase.

*Steps:*
1. Inventory all 144 crypto call sites and 76 dependencies. Confirm which perform RSA key exchange and which perform RSA signatures or certificates; signatures are out of scope for this phase. Evidence for RSA comes from both the llm and rule detectors, so validate it manually.
2. Identify the TLS/crypto libraries and versions in use. Upgrade to versions that support the X25519MLKEM768 hybrid group, for example OpenSSL 3.5+ or BoringSSL/AWS-LC builds with ML-KEM.
3. Enable X25519MLKEM768 as the preferred group on the server and client connection paths: client drivers, replication, backup and admin channels. Keep a classical fallback during rollout.
4. Update any application-level RSA key wrapping or key transport identified in step 1 to a hybrid KEM construction.
5. Roll out in staged rings: test, then replicas, then primary. Monitor handshake failures, latency and packet size (larger ClientHello).
6. Once all peers negotiate the hybrid group, remove RSA key transport and non-hybrid groups from the allowed configuration.

*Reviewer should check:*
- Whether the 2026.9 start is resourced and committed, given the at-risk deadline and p90 overrun; consider adding capacity or parallelising.
- Whether a confirmed inventory of RSA usage shows key exchange versus signatures, since the evidence comes from automated detectors.
- Whether library and driver support for X25519MLKEM768 has been verified across all dependencies.
- Whether there is a plan for previously harvested or stored health data, given the 48.2-year shelf life.
- Whether a follow-on phase is scheduled for ML-DSA/SLH-DSA authentication before 2035.

**backup_archive-054:P1** (claude-opus-5-5)

Approve Phase 1 migration of backup_archive-054 (vendor-managed health-data backup archive, RSA-based key exchange detected by both rule and LLM scanners) to hybrid X25519MLKEM768 key establishment (FIPS 203 ML-KEM-768 + X25519). Estimated effort is 0.33 yr (p50) to 1.42 yr (p90). Planned start is 2026.9 with finish at 2027.23 (p50) or 2028.32 (p90), well ahead of the 2030 deprecation deadline. Priority is 0.991.

*Target:* Key establishment: X25519MLKEM768 hybrid (ML-KEM-768 per FIPS 203 combined with X25519) on all backup transport and key-encapsulation paths. RSA key exchange disabled once all peers are migrated. Fallbacks are logged and time-boxed. Signatures and authentication are out of scope for this action (separate ML-DSA/SLH-DSA phase).

*Steps:*
1. Confirm with the vendor that a supported release offers X25519MLKEM768 (or an equivalent FIPS 203 hybrid) for the backup transport and key-wrapping paths. Obtain timeline and contractual commitment.
2. Inventory all 19 crypto call sites and 19 dependencies. Map each RSA key-exchange or key-wrap use: transport, archive encryption keys, and replication.
3. Stand up a staging environment. Enable hybrid key exchange with classical fallback disabled for internal peers and allowed only where an unmigrated dependency forces it (log every fallback).
4. Test backup and restore end to end, including restore of existing RSA-wrapped archives.
5. Roll out in waves to production backup targets, monitoring handshake failures and throughput.
6. Plan follow-on work: re-wrap or re-encrypt retained archive keys under the hybrid/PQ scheme, because existing RSA-protected backups remain harvestable. This should be a separate tracked action if it is out of scope here.

*Reviewer should check:*
- Vendor written confirmation of hybrid ML-KEM support, FIPS 140-3 module status, and release dates.
- Whether re-protection of existing retained RSA-wrapped archives is scoped, here or in a linked action, given the 47.6-year shelf life.
- That the 19 dependencies have been checked for hybrid compatibility. The asset data gives only counts, not which dependencies support hybrid.
- That RSA usage is actually key exchange or key wrap and not signatures. Evidence comes from automated scanners and should be confirmed.
- That restore-test and rollback criteria are defined before production waves begin.
- That the estimate is credible: the true migration effort is unknown, and the p90 is about 4x the p50.

All 10 briefs are in `briefs.json`.
