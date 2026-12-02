import json
from types import SimpleNamespace

from pqcmigrate import discover, llm
from pqcmigrate.discover import CryptoLineClassifier, rule_label, scan_tree, to_cbom
from pqcmigrate.govern import ApprovalQueue, AuditLog
from pqcmigrate.migrate import build_plan
from pqcmigrate.migration_time import MigrationTimeModel
from pqcmigrate.pipeline import run
from pqcmigrate.score import Asset, ThreatTimeline, rank_assets
from pqcmigrate.synth import make_assets, make_line_corpus


def test_rules():
    assert rule_label("KexAlgorithms diffie-hellman-group14-sha256") == "DH"
    assert rule_label("ssl_ecdh_curve X25519MLKEM768;") == "SAFE"
    assert rule_label("key = rsa.generate_private_key(65537, 2048)") == "RSA"
    assert rule_label("for x in items: total += x") is None


def test_classifier_generalises_to_held_out_phrasing():
    clf = CryptoLineClassifier().fit(*make_line_corpus(150, seed=1))
    lines, labels = make_line_corpus(40, seed=2, held_out=True)
    acc = sum(p == t for (p, _), t in zip(clf.predict(lines), labels)) / len(labels)
    assert acc > 0.7


def test_scan_and_cbom(tmp_path):
    (tmp_path / "vpn").mkdir()
    (tmp_path / "vpn" / "cfg.conf").write_text("KexAlgorithms diffie-hellman-group14-sha256\nname = vpn\n")
    f = scan_tree(tmp_path)
    assert len(f) == 1 and f[0].asset == "vpn" and f[0].label == "DH"
    cbom = to_cbom(f)
    assert cbom["components"][0]["name"] == "DH"


def test_certificate_scan(tmp_path):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    (tmp_path / "pki").mkdir()
    (tmp_path / "pki" / "ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    f = scan_tree(tmp_path)
    assert f[0].method == "cert" and f[0].algorithm == "ECDSA"


def test_migration_model_beats_baseline():
    m = MigrationTimeModel().fit(make_assets(400, seed=3))
    ev = m.evaluate(make_assets(100, seed=4))
    assert ev["mae_model_years"] < ev["mae_baseline_years"]


def test_plan_puts_key_exchange_first_and_respects_capacity():
    recs = {a.name: a for a in make_assets(30, seed=5)}
    y = {n: (1.0, 2.0) for n in recs}
    scores = rank_assets([Asset(n, ["RSA"], r.shelf_life_years, 2.0, usage=r.usage) for n, r in recs.items()],
                         ThreatTimeline(seed=1))
    plan = build_plan(scores, recs, y, now=2027.0, capacity=2)
    first_p2 = min(a.start for a in plan if a.phase == 2)
    assert sum(a.start == 2027.0 for a in plan) <= 2
    for a in plan:
        if a.phase == 2:
            p1 = [b for b in plan if b.asset == a.asset and b.phase == 1]
            assert not p1 or a.start >= p1[0].finish_p50
    assert any(a.phase == 1 for a in plan if a.start < first_p2 + 1e-9)


def test_governance_requires_reviewer_and_log_is_tamper_evident(tmp_path):
    recs = {a.name: a for a in make_assets(5, seed=6)}
    scores = rank_assets([Asset(n, ["RSA"], 30, 2, usage=r.usage) for n, r in recs.items()], ThreatTimeline(seed=1))
    plan = build_plan(scores, recs, {n: (1, 2) for n in recs}, 2027.0, evidence={n: "RSA (llm)" for n in recs})
    log = AuditLog(tmp_path / "a.jsonl")
    q = ApprovalQueue(plan, log)
    assert q.executable() == []
    assert q.bulk_approve("alice", 0.0) == []  # LLM-only evidence is never bulk-approved
    try:
        q.decide(plan[0].id, "", True)
        assert False
    except ValueError:
        pass
    q.decide(plan[0].id, "alice", True, "checked")
    assert len(q.executable()) == 1
    assert AuditLog.verify(tmp_path / "a.jsonl")
    lines = (tmp_path / "a.jsonl").read_text().splitlines()
    rec = json.loads(lines[0]); rec["data"]["priority"] = 0
    lines[0] = json.dumps(rec)
    (tmp_path / "a.jsonl").write_text("\n".join(lines) + "\n")
    assert not AuditLog.verify(tmp_path / "a.jsonl")


def test_llm_reviewer_parses_structured_output(monkeypatch):
    class FakeMessages:
        def create(self, **kw):
            assert kw["model"] == "claude-opus-5-5"
            assert "untrusted" in kw["system"]
            body = {"results": [{"id": 0, "label": "RSA", "confidence": 0.9},
                                {"id": 1, "label": "none", "confidence": 0.8}]}
            return SimpleNamespace(stop_reason="end_turn",
                                   content=[SimpleNamespace(type="text", text=json.dumps(body))])
    rv = llm.ClaudeReviewer.__new__(llm.ClaudeReviewer)
    rv.client = SimpleNamespace(beta=SimpleNamespace(messages=FakeMessages()))
    rv.batch_size, rv.effort, rv.calls = 60, "low", 0
    out = list(rv.classify([("a", "a/x:1", "new RSACryptoServiceProvider(2048)"), ("a", "a/x:2", "x = 1")]))
    assert out[0][3] == "RSA" and out[1][3] == "none" and rv.calls == 1


def test_end_to_end(tmp_path):
    res = run(tmp_path / "out", n_assets=40, seed=1)
    m = res["metrics"]
    assert m["ranking"]["precision_at_k_ai"] >= m["ranking"]["precision_at_k_random"]
    for f in ("cbom.json", "scores.csv", "migration_plan.csv", "model_card.json", "report.md"):
        assert (tmp_path / "out" / f).exists()
    assert AuditLog.verify(tmp_path / "out" / "audit_log.jsonl")


def test_real_scan_sheet_and_grade(tmp_path):
    import csv as _csv

    from pqcmigrate.scan import grade, scan

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "key = rsa.generate_private_key(65537, 2048)\n"
        "# RSA is mentioned in this comment only\n"
        "signing_key = load_signing_key(path)\n"
        "total = price * qty\n")
    summary = scan(str(repo), str(tmp_path / "out"), use_llm=False, exclude=set(), max_llm_lines=10,
                   eval_sample=10)
    assert summary["eval_sample"] >= 3
    sheet = tmp_path / "out" / "review_sheet.csv"
    rows = list(_csv.DictReader(open(sheet)))
    for r in rows:
        r["truth"] = "RSA" if "rsa." in r["snippet"] or "import rsa" in r["snippet"] else "none"
    with open(sheet, "w", newline="") as fh:
        w = _csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    g = grade([str(sheet)])
    assert g["rules"]["recall"] == 1.0
    assert g["rules"]["precision"] < 1.0  # the comment is a false alarm for rules
    assert "not run" in g["rules+ml+claude_verify"]


def test_dotenv_and_globs(tmp_path, monkeypatch):
    from pqcmigrate import expand_globs, load_dotenv

    (tmp_path / ".env").write_text('# comment\nANTHROPIC_API_KEY="abc123"\n')
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    load_dotenv(str(tmp_path / ".env"))
    import os
    assert os.environ["ANTHROPIC_API_KEY"] == "abc123"
    for d in ("a", "b"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "s.csv").write_text("x")
    assert len(expand_globs([str(tmp_path / "*" / "s.csv")])) == 2


def test_locations_use_forward_slashes(tmp_path):
    (tmp_path / "svc" / "sub").mkdir(parents=True)
    (tmp_path / "svc" / "sub" / "a.py").write_text("key = rsa.generate_private_key(65537, 2048)\n")
    f = scan_tree(tmp_path)
    assert f[0].location == "svc/sub/a.py:1"  # same on Windows, so findings match the ground truth


def test_real_scan_with_claude_path(tmp_path, monkeypatch):
    """Exercise the Claude branch of the scanner with a fake reviewer (no network)."""
    import csv as _csv

    from pqcmigrate import llm as _llm
    from pqcmigrate.scan import grade, scan

    class FakeReviewer:
        def __init__(self, *a, **k):
            self.calls = 0

        def classify(self, items):
            self.calls += 1
            for asset, loc, line in items:
                yield asset, loc, line, ("RSA" if "rsa." in line else "none"), 0.9

    monkeypatch.setattr(_llm, "ClaudeReviewer", FakeReviewer)
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "app.py").write_text(
        "key = rsa.generate_private_key(65537, 2048)\n# RSA mentioned in a comment\n"
        "signing_key = load_signing_key(path)\nexchange_rate = 1.2\n")
    summary = scan(str(repo), str(tmp_path / "out"), use_llm=True, exclude=set(), max_llm_lines=50, eval_sample=10)
    assert summary["llm_calls"] >= 1
    sheet = tmp_path / "out" / "review_sheet.csv"
    rows = list(_csv.DictReader(open(sheet)))
    assert all(r["claude"] for r in rows)
    for r in rows:
        r["truth"] = "RSA" if "rsa." in r["snippet"] else "none"
    with open(sheet, "w", newline="") as fh:
        w = _csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    g = grade([str(sheet)])
    assert g["rules+ml+claude_verify"]["precision"] == 1.0
    findings = json.loads((tmp_path / "out" / "findings.json").read_text())
    assert [f["location"] for f in findings] == ["pkg/app.py:1"]  # the comment hit was dropped by Claude
