"""End-to-end tests for arpguard.engine.Analyzer against the sample_data files."""

from __future__ import annotations

from arpguard.detectors import (
    RULE_GATEWAY_MAC_CHANGE,
    RULE_IP_CONFLICT,
    RULE_MAC_FLOOD,
    RULE_SUSPICIOUS_OUI,
)
from arpguard.engine import Analyzer, AnalyzerConfig


def _rule_ids(findings):
    return sorted(f.rule_id for f in findings)


def test_analyze_clean_sample_has_no_findings(sample_data):
    analyzer = Analyzer()
    findings = analyzer.analyze_files([str(sample_data / "clean_snapshot.txt")])
    assert findings == []


def test_analyze_poisoned_sample_flags_conflict(sample_data):
    analyzer = Analyzer()
    findings = analyzer.analyze_files(
        [str(sample_data / "poisoned_snapshot.txt")]
    )
    ids = _rule_ids(findings)
    assert RULE_IP_CONFLICT in ids
    assert RULE_SUSPICIOUS_OUI in ids


def test_analyze_flood_sample_flags_mac_flood(sample_data):
    analyzer = Analyzer()
    findings = analyzer.analyze_files([str(sample_data / "flood_snapshot.csv")])
    ids = _rule_ids(findings)
    assert RULE_MAC_FLOOD in ids
    # The flooding MAC is locally-administered, so it is also flagged as OUI.
    assert RULE_SUSPICIOUS_OUI in ids


def test_analyze_gateway_change_across_two_snapshots(sample_data):
    config = AnalyzerConfig(gateway_ip="192.168.1.1")
    analyzer = Analyzer(config)
    findings = analyzer.analyze_files(
        [
            str(sample_data / "gateway_t1.txt"),
            str(sample_data / "gateway_t2.txt"),
        ]
    )
    assert any(f.rule_id == RULE_GATEWAY_MAC_CHANGE for f in findings)


def test_analyze_findings_are_deterministically_sorted(sample_data):
    config = AnalyzerConfig(gateway_ip="192.168.1.1")
    analyzer = Analyzer(config)
    paths = [
        str(sample_data / "gateway_t1.txt"),
        str(sample_data / "gateway_t2.txt"),
    ]
    run1 = analyzer.analyze_files(paths)
    run2 = analyzer.analyze_files(paths)
    keys1 = [f.sort_key() for f in run1]
    keys2 = [f.sort_key() for f in run2]
    assert keys1 == keys2
    # Non-increasing severity order.
    sev = [f.severity.value for f in run1]
    assert sev == sorted(sev, reverse=True)


def test_analyze_respects_flood_threshold_config(sample_data):
    # With a threshold higher than the flood (6 IPs), mac_flood must not fire.
    config = AnalyzerConfig(flood_threshold=99)
    analyzer = Analyzer(config)
    findings = analyzer.analyze_files([str(sample_data / "flood_snapshot.csv")])
    assert all(f.rule_id != RULE_MAC_FLOOD for f in findings)


def test_analyze_no_oui_config_disables_oui(sample_data):
    config = AnalyzerConfig(check_oui=False)
    analyzer = Analyzer(config)
    findings = analyzer.analyze_files(
        [str(sample_data / "poisoned_snapshot.txt")]
    )
    assert all(f.rule_id != RULE_SUSPICIOUS_OUI for f in findings)
    # The IP conflict is still detected.
    assert any(f.rule_id == RULE_IP_CONFLICT for f in findings)


def test_analyze_default_config_values():
    config = AnalyzerConfig()
    assert config.gateway_ip is None
    assert config.flood_threshold == 5
    assert config.check_oui is True
