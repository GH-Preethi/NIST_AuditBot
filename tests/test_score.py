from pqcmigrate.score import Asset, ThreatTimeline, rank_assets, score_asset


def tl():
    return ThreatTimeline(seed=1)


def test_long_lived_rsa_is_highly_exposed():
    s = score_asset(Asset("health records", ["RSA"], 30, 5), tl())
    assert s.p_exposed > 0.9
    assert s.vulnerable_algorithms == ["RSA"]


def test_short_lived_data_low_exposure():
    s = score_asset(Asset("session cache", ["ECDH"], 0.1, 1), tl())
    assert s.p_exposed < 0.05


def test_quantum_safe_asset_scores_zero():
    s = score_asset(Asset("backup", ["AES-256", "ML-KEM"], 50, 1), tl())
    assert s.p_exposed == 0 and s.priority == 0


def test_not_harvestable_scores_zero():
    s = score_asset(Asset("air-gapped", ["RSA"], 50, 1, exposed_to_capture=False), tl())
    assert s.priority == 0


def test_key_exchange_ranks_above_equal_signature():
    ranked = rank_assets([
        Asset("code signing", ["ECDSA"], 15, 3, usage="signature"),
        Asset("vpn", ["ECDH"], 15, 3, usage="key_exchange"),
    ], tl())
    assert ranked[0].asset == "vpn"


def test_bad_cdf_rejected():
    import pytest
    with pytest.raises(ValueError):
        ThreatTimeline({0: 0.0, 10: 0.5})
