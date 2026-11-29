"""Discover stage: build a cryptographic inventory (NIST SP 1800-38 style).

Three layers, from cheapest to most expensive:
  1. Rules: regexes and certificate parsing catch the obvious cases.
  2. ML classifier: a TF-IDF + logistic regression model labels code lines the
     rules can't decide (e.g. a generic `generate_key(...)` call).
  3. LLM (optional, off by default): lines the classifier is unsure about go to
     Claude for a second opinion. See llm.py.

Output is a list of Finding objects, exportable as a CycloneDX-style CBOM.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

# Classifier labels. "none" = no quantum-relevant crypto on this line.
LABELS = ["RSA", "ECC", "DH", "SAFE", "none"]

# label -> (algorithm name used downstream, usage)
LABEL_INFO = {
    "RSA": ("RSA", "both"),
    "ECC": ("ECDSA", "both"),
    "DH": ("DH", "key_exchange"),
    "SAFE": ("ML-KEM", "key_exchange"),
}

RULES: list[tuple[str, re.Pattern]] = [
    ("SAFE", re.compile(r"ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA|Kyber|Dilithium|X25519MLKEM768", re.I)),
    ("RSA", re.compile(r"\bRSA\b|rsa\.generate|RSA_generate_key|KeyPairGenerator\.getInstance\(\"RSA\"|ssh-rsa|PKCS1|RSA-OAEP|\bRS256\b", re.I)),
    ("ECC", re.compile(r"ECDSA|ECDHE?|secp256|secp384|prime256v1|P-256|P-384|ed25519|x25519|ecdsa-sha2|\bES256\b|ec\.generate_private_key", re.I)),
    ("DH", re.compile(r"\bDHE?\b|Diffie.?Hellman|dh\.generate_parameters|ffdhe|diffie-hellman-group", re.I)),
]

SCAN_EXT = {".py", ".java", ".js", ".ts", ".go", ".c", ".cpp", ".cs", ".rb", ".conf", ".cfg",
            ".yaml", ".yml", ".json", ".ini", ".toml", ".txt", ".pub", ".properties"}
CERT_EXT = {".pem", ".crt", ".cer"}


@dataclass
class Finding:
    asset: str  # system / service the file belongs to (top-level folder)
    location: str  # file:line
    snippet: str
    label: str
    algorithm: str
    usage: str
    method: str  # rule | ml | llm | cert
    confidence: float


def rule_label(line: str) -> str | None:
    for label, pat in RULES:
        if pat.search(line):
            return label
    return None


class CryptoLineClassifier:
    """Character n-gram model: robust to identifiers like `genRsaKeyPair`."""

    def __init__(self):
        self.model = Pipeline([
            ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), lowercase=True, min_df=1)),
            ("clf", LogisticRegression(max_iter=2000, C=4.0, class_weight="balanced")),
        ])

    def fit(self, lines: list[str], labels: list[str]) -> "CryptoLineClassifier":
        self.model.fit(lines, labels)
        return self

    def predict(self, lines: list[str]) -> list[tuple[str, float]]:
        probs = self.model.predict_proba(lines)
        classes = self.model.classes_
        return [(classes[p.argmax()], float(p.max())) for p in probs]


def _looks_crypto(line: str) -> bool:
    """Cheap pre-filter so the classifier only sees candidate lines."""
    return bool(re.search(r"key|cipher|crypt|sign|tls|ssl|cert|kex|handshake|pair|curve|exchange|rsa|ec[_A-Z]|dh|modp|nacl",
                          line, re.I))


def scan_certificate(path: Path, asset: str) -> list[Finding]:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa

    out = []
    data = path.read_bytes()
    for i, block in enumerate(re.findall(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", data, re.S)):
        try:
            cert = x509.load_pem_x509_certificate(block)
        except ValueError:
            continue
        key = cert.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            label, algo, detail = "RSA", "RSA", f"RSA-{key.key_size}"
        elif isinstance(key, ec.EllipticCurvePublicKey):
            label, algo, detail = "ECC", "ECDSA", key.curve.name
        elif isinstance(key, ed25519.Ed25519PublicKey):
            label, algo, detail = "ECC", "ED25519", "Ed25519"
        elif isinstance(key, dsa.DSAPublicKey):
            label, algo, detail = "DH", "DSA", "DSA"
        else:
            label, algo, detail = "SAFE", type(key).__name__, type(key).__name__
        out.append(Finding(asset, f"{path}#cert{i}", f"{cert.subject.rfc4514_string()} [{detail}]",
                           label, algo, "signature", "cert", 1.0))
    return out


def scan_tree(root: str | Path, classifier: CryptoLineClassifier | None = None,
              ml_threshold: float = 0.45, llm=None) -> list[Finding]:
    """Scan a directory. Each top-level sub-folder is treated as one asset."""
    root = Path(root)
    findings: list[Finding] = []
    unsure: list[tuple[str, str, str]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        asset = rel.parts[0] if len(rel.parts) > 1 else "root"
        if path.suffix in CERT_EXT:
            findings.extend(scan_certificate(path, asset))
            continue
        if path.suffix not in SCAN_EXT:
            continue
        for n, line in enumerate(path.read_text(errors="ignore").splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            loc = f"{rel}:{n}"
            lab = rule_label(line)
            if lab:
                algo, usage = LABEL_INFO[lab]
                findings.append(Finding(asset, loc, line[:160], lab, algo, usage, "rule", 1.0))
            elif classifier and _looks_crypto(line):
                (pred, conf), = classifier.predict([line])
                if pred != "none" and conf >= ml_threshold:
                    algo, usage = LABEL_INFO[pred]
                    findings.append(Finding(asset, loc, line[:160], pred, algo, usage, "ml", round(conf, 3)))
                elif conf < ml_threshold:  # classifier unsure either way
                    unsure.append((asset, loc, line[:160]))
    if llm and unsure:
        for asset, loc, line, lab, conf in llm.classify(unsure):
            if lab != "none":
                algo, usage = LABEL_INFO[lab]
                findings.append(Finding(asset, loc, line, lab, algo, usage, "llm", conf))
    return findings


def to_cbom(findings: list[Finding]) -> dict:
    """Minimal CycloneDX 1.6 CBOM: one cryptographic-asset component per algorithm per asset."""
    comps = {}
    for f in findings:
        key = (f.asset, f.algorithm)
        c = comps.setdefault(key, {
            "type": "cryptographic-asset",
            "name": f.algorithm,
            "bom-ref": f"{f.asset}/{f.algorithm}",
            "cryptoProperties": {"assetType": "algorithm",
                                 "algorithmProperties": {"primitive": f.usage}},
            "properties": [{"name": "pqc:asset", "value": f.asset},
                           {"name": "pqc:quantumVulnerable", "value": str(f.label != "SAFE").lower()}],
            "evidence": {"occurrences": []},
        })
        c["evidence"]["occurrences"].append({"location": f.location, "additionalContext": f.method})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": list(comps.values())}


def save_findings(findings: list[Finding], path: str | Path) -> None:
    Path(path).write_text(json.dumps([asdict(f) for f in findings], indent=2))
