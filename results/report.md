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

Ranking (36 assets truly exposed, P >= 0.5):

| Ranking method | Precision@k | Spearman vs true priority |
|---|---|---|
| AI model | 0.944 | 0.968 |
| Shelf life only | 0.694 | 0.393 |
| Random | 0.298 | n/a |

### Top 10 assets

| # | Asset | Data | x | y (P90) | P(exposed) | Algorithms |
|---|---|---|---|---|---|---|
| 1 | mainframe_core-098 | health | 49.0 | 7.4 | 1.00 | DH, RSA |
| 2 | database-083 | health | 48.2 | 3.2 | 1.00 | RSA |
| 3 | backup_archive-054 | health | 47.6 | 1.4 | 1.00 | RSA |
| 4 | email_gateway-069 | health | 45.0 | 3.9 | 1.00 | ECDSA, RSA |
| 5 | email_gateway-053 | health | 44.1 | 3.3 | 1.00 | ECDSA, RSA |
| 6 | email_gateway-055 | health | 38.1 | 3.2 | 1.00 | ECDSA, RSA |
| 7 | vpn_gateway-022 | health | 34.7 | 6.4 | 1.00 | DH, ECDSA |
| 8 | vpn_gateway-011 | trade_secret | 37.9 | 2.5 | 1.00 | DH, ECDSA |
| 9 | mainframe_core-082 | health | 32.8 | 7.2 | 1.00 | DH, RSA |
| 10 | iot_fleet-080 | health | 29.7 | 7.9 | 0.98 | ECDSA |

## Migrate

Deadline outlook by number of migrations run in parallel (ok / at risk / miss):

| Parallel workstreams | Phase 1 ML-KEM by 2030 | Phase 2 ML-DSA by 2035 |
|---|---|---|
| 3 | 2 / 2 / 71 | 0 / 0 / 32 |
| 10 | 5 / 4 / 66 | 0 / 0 / 32 |
| 25 | 9 / 9 / 57 | 0 / 3 / 29 |
| 50 | 19 / 19 / 37 | 29 / 3 / 0 |
| unlimited | 32 / 22 / 21 | 29 / 3 / 0 |

28 assets hold data whose shelf life alone exceeds the median threat estimate (13.1 years). Migration cannot protect what is already harvested, so these need a retention decision.

## Govern

107 actions are waiting for human approval. Every AI recommendation is in the hash-chained `audit_log.jsonl`; see `model_card.json` for the NIST AI RMF mapping.

### Claude approval briefs (first 3)

**mainframe_core-098:P1** (claude-opus-5-5)

Approve Phase 1 for mainframe_core-098: replace quantum-vulnerable key establishment (DH and RSA, detected by rule, LLM and ML scanners) with hybrid X25519MLKEM768 (FIPS 203 ML-KEM-768 + X25519). The asset holds health data with a 49-year shelf life, is marked harvestable, and has p_exposed=1.0. It is legacy and vendor-managed, with 39 crypto call sites and 78 dependencies. The estimated effort is 2.95 years at p50 and 4.42 years at p90.

*Target:* TLS 1.3 (or the vendor-equivalent channel) with X25519MLKEM768 as the preferred key-exchange group, per FIPS 203 ML-KEM-768 combined with X25519. Classical-only groups are allowed only as a logged, time-boxed fallback for peers listed in the dependency inventory. All DH and RSA key transport is removed from key establishment. Signature/certificate migration to ML-DSA or SLH-DSA is deferred to a later phase.

*Steps:*
1. Confirm the inventory: verify all 39 crypto call sites and identify which use DH versus RSA for key establishment and which use RSA for signatures. Signatures are out of scope for this phase.
2. Engage the vendor: obtain a written roadmap and dates for FIPS 203 ML-KEM / X25519MLKEM768 support in the mainframe TLS/crypto stack, and confirm FIPS 140-3 validation status of the module.
3. Map the 78 dependencies and peers (usage=both: inbound and outbound) and record each one's hybrid KEX readiness.
4. Enable X25519MLKEM768 as the preferred group, with classical fallback kept temporarily for non-ready peers, behind a configuration flag in a non-production environment.
5. Run interoperability, performance and message-size tests (larger key shares and ciphertexts, possible MTU/buffer limits on legacy paths).
6. Roll out in stages, starting with the highest-volume external or harvestable links. Monitor the negotiated groups.
7. Track classical-only fallback connections and set a retirement date for them before 2030.
8. Arrange PQC training or vendor support to address low team skill (0.35).

*Reviewer should check:*
- Whether the vendor has committed to ML-KEM support and on what dates.
- Whether the 2026.9 start is resourced, given the deadline margin is only about 0.15 years at p50.
- Whether the RSA findings are key transport or signatures, to confirm the scope split.
- That the dependency and peer readiness list covers both inbound and outbound usage.
- The fallback policy and its sunset date before 2030.
- A contingency plan if p90 materializes, such as compensating controls (network segmentation, encrypted tunnels with PQC) for health data links.

**database-083:P1** (claude-opus-5-5)

Approve Phase 1 for database-083: replace RSA-based key exchange with hybrid X25519MLKEM768 (FIPS 203 ML-KEM-768 + X25519) on the database's key-establishment paths. The asset holds health data with a 48.2-year shelf life, is flagged harvestable, and p_exposed is 1.0. Planned start is 2026.9. Estimated duration is 2.88 years at p50 and 3.18 at p90, giving finish dates of 2029.78 (p50) and 2030.08 (p90) against a 2030 deadline. The action is rated at_risk.

*Target:* TLS 1.3 on all database connections, including client, replication and backup paths, using X25519MLKEM768 as the preferred and eventually required key-exchange group. RSA key transport is disabled. Server and client libraries must have FIPS 203-conformant ML-KEM-768. Certificates and signatures are unchanged in this phase.

*Steps:*
1. Inventory all 144 crypto call sites and 76 dependencies. Confirm which use RSA for key establishment (evidence: RSA flagged by both LLM and rule-based detection) and which use it for signatures or at-rest encryption, which are out of scope for this action.
2. Confirm that the TLS/driver stack on both the server and every client supports the X25519MLKEM768 named group, or identify which libraries need upgrading.
3. Enable hybrid X25519MLKEM768 key exchange on server listeners, initially alongside the existing groups. Prefer TLS 1.3 with ECDHE-only key exchange and remove RSA key transport.
4. Migrate client connections (application services, replication links, backup and admin tooling) in waves, prioritizing paths that carry health data over untrusted networks.
5. Once all clients negotiate the hybrid group, remove RSA key-exchange suites and classical-only groups from the server configuration.
6. Record the crypto inventory update and keep configuration crypto-agile for future parameter changes.

*Reviewer should check:*
- Whether the 2026.9 start is resourced. Given the at_risk status, consider extra staffing or earlier start to pull p90 under 2030.
- Whether the database stack and client drivers support the hybrid group today, since this is not stated in the asset data.
- That the scope covers replication, backup and internal links, not only client-facing ports.
- Whether separate actions exist for any RSA signature or at-rest encryption uses found during inventory.
- Compliance requirements for health data, such as FIPS-validated modules, that constrain library choice.

**backup_archive-054:P1** (claude-opus-5-5)

Approve Phase 1 for backup_archive-054: replace RSA-based key establishment with hybrid X25519MLKEM768 (FIPS 203 ML-KEM-768 + X25519). The asset is a vendor-managed health-data backup archive. Its data has a 47.6-year shelf life, it is harvestable (p_exposed 1.0), and both LLM and rule-based scans found RSA. It has 19 crypto call sites across 19 dependencies. Estimated effort is 0.33 years at p50 and 1.42 years at p90. Planned start is 2026.9, with finish at 2027.23 (p50) or 2028.32 (p90), ahead of the 2030 deprecation deadline.

*Target:* All key establishment for backup_archive-054 uses hybrid X25519MLKEM768 (ML-KEM-768 per FIPS 203 combined with X25519). This applies to backup transport such as TLS 1.3, using the vendor-supported hybrid group, and, where the vendor supports it, to at-rest key wrapping. RSA key transport is disabled after cutover. Symmetric data encryption is AES-256 or stronger (to be verified). Signature and certificate migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) is handled in a later phase.

*Steps:*
1. Confirm the vendor's PQC roadmap and get written confirmation that X25519MLKEM768 (or an equivalent hybrid ML-KEM-768 mode) is supported in the backup product, agent and storage transport, including version numbers.
2. Inventory all 19 crypto call sites and 19 dependencies. Classify each RSA use as key transport/encryption or as signatures, certificates or authentication; signatures are out of scope for this phase.
3. Determine where RSA protects data: in-transit TLS to the archive, RSA-wrapped data-encryption keys at rest, or both. Plan hybrid KEM key wrapping for at-rest key encapsulation if the vendor supports it.
4. Upgrade the vendor components and crypto libraries in a staging environment and enable the X25519MLKEM768 group as preferred, with classical fallback temporarily allowed for interoperability testing.
5. Run backup and restore tests in staging, including restores of archives created before the change, and measure handshake and throughput overhead.
6. Roll out to production in stages, then disable RSA key-transport cipher suites once all clients negotiate the hybrid group.
7. Re-wrap stored data-encryption keys under the hybrid scheme if feasible. Record which existing archives remain RSA-protected and therefore stay harvest-exposed.
8. Update the crypto inventory and evidence records for backup_archive-054.

*Reviewer should check:*
- The vendor has committed in writing to hybrid ML-KEM support, with dates consistent with the 2028.32 p90 finish.
- Scope: whether at-rest key wrapping is included or only transport. If only transport, decide on a plan for the existing long-retention health archives.
- Health-data regulatory and retention requirements, such as HIPAA or local equivalents, are satisfied during the change, including audit logging.
- Rollback and fallback windows are time-bounded so classical-only key exchange does not persist.
- The re-encryption and re-wrapping policy for historical archives, given the 47.6-year shelf life.
- Whether the 1.42-year p90 estimate is credible given 19 dependencies and the team skill of 0.82; the true effort is unknown.

All 10 briefs are in `briefs.json`.
