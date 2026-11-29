"""Synthetic data so the model can be trained and evaluated without real org data.

Everything here is generated, labeled, and seeded, so results are reproducible.
Training and test material use DIFFERENT templates and identifier pools, so the
classifier's test score is not inflated by memorized strings.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from pathlib import Path

# ---------------------------------------------------------------- asset model

SYSTEM_TYPES = {
    # type: (base migration years, typical usage, harvestable over network?)
    "web_app": (0.8, "key_exchange", True),
    "vpn_gateway": (1.2, "key_exchange", True),
    "database": (1.5, "key_exchange", True),
    "backup_archive": (1.0, "key_exchange", True),
    "email_gateway": (1.3, "both", True),
    "pki_root_ca": (3.0, "signature", False),
    "code_signing": (2.0, "signature", False),
    "iot_fleet": (4.0, "both", True),
    "mainframe_core": (4.5, "both", True),
    "partner_api": (1.8, "key_exchange", True),
}

DATA_CLASSES = {
    # class: (min, max) years the data must stay confidential
    "public": (0, 0.1),
    "internal": (0.5, 3),
    "confidential": (3, 10),
    "financial": (7, 12),
    "regulated_pii": (10, 30),
    "health": (20, 50),
    "trade_secret": (10, 40),
}


@dataclass
class AssetRecord:
    name: str
    system_type: str
    data_class: str
    shelf_life_years: float
    loc_k: float  # thousands of lines of code
    n_dependencies: int
    crypto_call_sites: int
    vendor_managed: bool
    legacy: bool
    hardware_bound: bool
    team_pqc_skill: float  # 0..1
    true_migration_years: float  # ground truth y (hidden from the model)

    @property
    def usage(self) -> str:
        return SYSTEM_TYPES[self.system_type][1]

    @property
    def harvestable(self) -> bool:
        return SYSTEM_TYPES[self.system_type][2]


def _true_y(r: random.Random, st, loc_k, deps, sites, vendor, legacy, hw, skill) -> float:
    base = SYSTEM_TYPES[st][0]
    y = base + 0.004 * loc_k + 0.03 * deps + 0.01 * sites
    y *= 1.6 if legacy else 1.0
    y *= 1.8 if hw else 1.0
    y *= 0.7 if vendor else 1.0  # vendor ships the upgrade
    y *= 1.4 - 0.6 * skill
    # 0.55 calibrates the median system to ~2.5 years (assumption: state it in the paper).
    return round(max(0.2, 0.55 * y * r.lognormvariate(0, 0.25)), 2)


def make_assets(n: int, seed: int = 0) -> list[AssetRecord]:
    r = random.Random(seed)
    out = []
    for i in range(n):
        st = r.choice(list(SYSTEM_TYPES))
        dc = r.choice(list(DATA_CLASSES))
        lo, hi = DATA_CLASSES[dc]
        loc_k = round(r.lognormvariate(3.5, 1.0), 1)
        deps = r.randint(1, 80)
        sites = r.randint(1, 200)
        vendor = r.random() < 0.35
        legacy = r.random() < 0.3 or st == "mainframe_core"
        hw = st in ("iot_fleet", "pki_root_ca") or r.random() < 0.05
        skill = round(r.random(), 2)
        out.append(AssetRecord(
            name=f"{st}-{i:03d}", system_type=st, data_class=dc,
            shelf_life_years=round(r.uniform(lo, hi), 1), loc_k=loc_k, n_dependencies=deps,
            crypto_call_sites=sites, vendor_managed=vendor, legacy=legacy, hardware_bound=hw,
            team_pqc_skill=skill,
            true_migration_years=_true_y(r, st, loc_k, deps, sites, vendor, legacy, hw, skill)))
    return out


# --------------------------------------------------------- code line corpus

_TRAIN_TEMPLATES = {
    "RSA": ["key = rsa.generate_private_key(public_exponent=65537, key_size={bits})",
            "KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");",
            "{v} = generate_keypair(bits={bits})",
            "cipher = PKCS1_OAEP.new({v}_pub)",
            "ssh_key_type = ssh-rsa",
            "openssl genpkey -algorithm rsa -pkeyopt rsa_keygen_bits:{bits}",
            "jwt.encode(payload, {v}_priv, algorithm='RS256')",
            "{v}.modulus_bits = {bits}"],
    "ECC": ["{v} = ec.generate_private_key(ec.SECP256R1())",
            "KeyPairGenerator.getInstance(\"EC\").initialize(256);",
            "curve: prime256v1",
            "{v} = new KeyPair(curve=\"P-256\")",
            "signing_alg: ES256",
            "ssh_key_type = ecdsa-sha2-nistp256",
            "{v} = Ed25519PrivateKey.generate()",
            "elliptic.GenerateKey(elliptic.P384(), rand.Reader)"],
    "DH": ["params = dh.generate_parameters(generator=2, key_size={bits})",
           "ssl_dhparam /etc/ssl/dhparam{bits}.pem;",
           "KexAlgorithms diffie-hellman-group14-sha256",
           "{v} = modp_group(14).shared_secret(peer_pub)",
           "SSLCipherSuite DHE-RSA-AES256-GCM-SHA384",
           "kex = group{g}"],
    "SAFE": ["{v} = MLKEM768.keygen()",
             "kem = oqs.KeyEncapsulation(\"ML-KEM-768\")",
             "ssl_ecdh_curve X25519MLKEM768;",
             "sig = MLDSA65.sign({v}, msg)",
             "cipher = AES.new({v}, AES.MODE_GCM)  # AES-256",
             "digest = hashlib.sha384(data).digest()"],
    "none": ["for {v} in items: total += {v}.price",
             "logger.info(\"cache key %s\", {v})",
             "{v} = dict(key=value)",
             "if user.has_role('admin'): return True",
             "keyboard_layout = 'en-US'",
             "sign_up_form = SignUpForm(request.POST)",
             "certificate_of_completion.pdf",
             "monkey = load_sprite('{v}.png')",
             "tls_enabled = settings.get('{v}')",
             "exchange_rate = fetch_rate('USD', 'EUR')"],
}

# Held-out templates: different wording the classifier has never seen.
_TEST_TEMPLATES = {
    "RSA": ["priv = RSA.importKey(open('{v}.key').read())",
            "{v}_keys = crypto.generateKeyPairSync('rsa', {{ modulusLength: {bits} }})",
            "new RSACryptoServiceProvider({bits})",
            "make_rsa_pair({v}, {bits})"],
    "ECC": ["{v} = ECDSA.generate(curve='secp384r1')",
            "crypto.generateKeyPairSync('ec', {{ namedCurve: 'P-256' }})",
            "{v} = nacl.signing.SigningKey.generate()  # ed25519",
            "ECKeyPair {v} = curve25519_keypair()"],
    "DH": ["{v} = DiffieHellman(prime_bits={bits})",
           "crypto.createDiffieHellman({bits})",
           "tls_dh_params = ffdhe{bits}",
           "group = KexGroup.MODP_{bits}"],
    "SAFE": ["shared = kyber768.decaps({v}, ct)",
             "signer = Dilithium3()",
             "kms.encrypt(KeyId={v}, EncryptionAlgorithm='SYMMETRIC_DEFAULT')  # AES-256-GCM"],
    "none": ["return render(request, '{v}.html')",
             "primary_key = models.AutoField()",
             "signal.signal(SIGTERM, handler)",
             "{v}_exchange = MarketExchange('NYSE')",
             "handshake_count += 1"],
}

_IDENTS_TRAIN = ["svc", "client", "server", "node", "token", "user", "session", "api", "edge", "gw"]
_IDENTS_TEST = ["vault", "billing", "hr", "ledger", "portal", "sensor", "relay", "agent"]


def _fill(r: random.Random, t: str, idents) -> str:
    return t.format(v=r.choice(idents), bits=r.choice([1024, 2048, 3072, 4096]), g=r.choice([1, 2, 5, 14, 16]))


def make_line_corpus(n_per_label: int = 120, seed: int = 0, held_out: bool = False):
    r = random.Random(seed)
    templates = _TEST_TEMPLATES if held_out else _TRAIN_TEMPLATES
    idents = _IDENTS_TEST if held_out else _IDENTS_TRAIN
    lines, labels = [], []
    for lab, ts in templates.items():
        for _ in range(n_per_label):
            lines.append(_fill(r, r.choice(ts), idents))
            labels.append(lab)
    return lines, labels


# --------------------------------------------------------- file tree for scans

def write_org_tree(assets: list[AssetRecord], root: str | Path, seed: int = 0) -> dict[str, str]:
    """Write one folder per asset with code/config lines. Returns {file:line -> true label}."""
    r = random.Random(seed)
    root = Path(root)
    truth: dict[str, str] = {}
    algo_for_type = {
        "web_app": ["RSA", "ECC"], "vpn_gateway": ["DH", "ECC"], "database": ["RSA"],
        "backup_archive": ["RSA"], "email_gateway": ["RSA", "ECC"], "pki_root_ca": ["RSA"],
        "code_signing": ["ECC", "RSA"], "iot_fleet": ["ECC"], "mainframe_core": ["RSA", "DH"],
        "partner_api": ["RSA", "ECC", "DH"],
    }
    for a in assets:
        d = root / a.name
        d.mkdir(parents=True, exist_ok=True)
        lines = []
        already_safe = r.random() < 0.15
        for _ in range(r.randint(3, 8)):
            lab = "SAFE" if already_safe else r.choice(algo_for_type[a.system_type])
            lines.append((lab, _fill(r, r.choice(_TEST_TEMPLATES[lab]), _IDENTS_TEST)))
        for _ in range(r.randint(8, 20)):
            lines.append(("none", _fill(r, r.choice(_TEST_TEMPLATES["none"]), _IDENTS_TEST)))
        r.shuffle(lines)
        f = d / "main.py"
        f.write_text("\n".join(t for _, t in lines) + "\n")
        for i, (lab, _) in enumerate(lines, 1):
            truth[f"{a.name}/main.py:{i}"] = lab
    return truth
