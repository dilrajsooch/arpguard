"""Tests for the individual detection rules in arpguard.detectors."""

from __future__ import annotations

from arpguard.detectors import (
    DEFAULT_FLOOD_THRESHOLD,
    RULE_GATEWAY_MAC_CHANGE,
    RULE_IP_CONFLICT,
    RULE_MAC_FLOOD,
    RULE_SUSPICIOUS_OUI,
    detect_gateway_change,
    detect_ip_conflicts,
    detect_mac_flood,
    detect_suspicious_oui,
    run_all,
)
from arpguard.models import Severity

from conftest import make_snapshot


# --------------------------------------------------------------------------- #
# detect_ip_conflicts                                                         #
# --------------------------------------------------------------------------- #
def test_ip_conflict_fires_on_differing_macs():
    snap = make_snapshot(
        [
            ("192.168.1.20", "a4:83:e7:aa:bb:cc"),
            ("192.168.1.20", "de:ad:be:ef:00:01"),
        ]
    )
    findings = detect_ip_conflicts(snap)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == RULE_IP_CONFLICT
    assert f.severity is Severity.CRITICAL
    assert f.ips == ["192.168.1.20"]
    assert f.macs == ["a4:83:e7:aa:bb:cc", "de:ad:be:ef:00:01"]


def test_ip_conflict_not_fired_on_duplicate_identical_binding():
    snap = make_snapshot(
        [
            ("192.168.1.20", "a4:83:e7:aa:bb:cc"),
            ("192.168.1.20", "a4:83:e7:aa:bb:cc"),
        ]
    )
    assert detect_ip_conflicts(snap) == []


def test_ip_conflict_none_for_distinct_ips():
    snap = make_snapshot(
        [
            ("192.168.1.1", "3c:22:fb:11:22:33"),
            ("192.168.1.2", "00:1a:2b:3c:4d:5e"),
        ]
    )
    assert detect_ip_conflicts(snap) == []


# --------------------------------------------------------------------------- #
# detect_mac_flood — boundary behaviour                                       #
# --------------------------------------------------------------------------- #
def test_mac_flood_fires_exactly_at_threshold():
    mac = "de:ad:be:ef:00:99"
    entries = [("192.168.1.{0}".format(i), mac) for i in range(1, 6)]  # 5 IPs
    snap = make_snapshot(entries)
    findings = detect_mac_flood(snap, threshold=5)
    assert len(findings) == 1
    assert findings[0].rule_id == RULE_MAC_FLOOD
    assert findings[0].severity is Severity.HIGH
    assert len(findings[0].ips) == 5


def test_mac_flood_does_not_fire_below_threshold():
    mac = "de:ad:be:ef:00:99"
    entries = [("192.168.1.{0}".format(i), mac) for i in range(1, 5)]  # 4 IPs
    snap = make_snapshot(entries)
    assert detect_mac_flood(snap, threshold=5) == []


def test_mac_flood_dedupes_repeated_ip():
    mac = "de:ad:be:ef:00:99"
    entries = [("192.168.1.1", mac)] * 6  # same IP repeated -> 1 distinct IP
    snap = make_snapshot(entries)
    assert detect_mac_flood(snap, threshold=5) == []


def test_mac_flood_uses_default_threshold():
    assert DEFAULT_FLOOD_THRESHOLD == 5


# --------------------------------------------------------------------------- #
# detect_gateway_change                                                       #
# --------------------------------------------------------------------------- #
def test_gateway_change_across_two_snapshots():
    t1 = make_snapshot(
        [("192.168.1.1", "3c:22:fb:11:22:33")], label="t1", index=0
    )
    t2 = make_snapshot(
        [("192.168.1.1", "de:ad:be:ef:00:01")], label="t2", index=1
    )
    findings = detect_gateway_change([t1, t2], gateway_ip="192.168.1.1")
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == RULE_GATEWAY_MAC_CHANGE
    assert f.severity is Severity.CRITICAL
    assert f.macs == ["3c:22:fb:11:22:33", "de:ad:be:ef:00:01"]


def test_gateway_change_no_finding_single_snapshot():
    t1 = make_snapshot([("192.168.1.1", "3c:22:fb:11:22:33")], label="t1")
    assert detect_gateway_change([t1], gateway_ip="192.168.1.1") == []


def test_gateway_change_no_finding_when_mac_stable():
    t1 = make_snapshot([("192.168.1.1", "3c:22:fb:11:22:33")], index=0)
    t2 = make_snapshot([("192.168.1.1", "3c:22:fb:11:22:33")], index=1)
    assert detect_gateway_change([t1, t2], gateway_ip="192.168.1.1") == []


def test_gateway_change_no_gateway_ip_returns_empty():
    t1 = make_snapshot([("192.168.1.1", "3c:22:fb:11:22:33")], index=0)
    t2 = make_snapshot([("192.168.1.1", "de:ad:be:ef:00:01")], index=1)
    assert detect_gateway_change([t1, t2], gateway_ip=None) == []
    assert detect_gateway_change([t1, t2], gateway_ip="") == []


def test_gateway_change_skips_snapshots_without_gateway():
    t1 = make_snapshot([("192.168.1.1", "3c:22:fb:11:22:33")], index=0)
    t2 = make_snapshot([("192.168.1.9", "00:1a:2b:3c:4d:5e")], index=1)
    t3 = make_snapshot([("192.168.1.1", "de:ad:be:ef:00:01")], index=2)
    findings = detect_gateway_change([t1, t2, t3], gateway_ip="192.168.1.1")
    assert len(findings) == 1


# --------------------------------------------------------------------------- #
# detect_suspicious_oui                                                       #
# --------------------------------------------------------------------------- #
def test_suspicious_oui_flags_locally_administered():
    snap = make_snapshot([("192.168.1.20", "de:ad:be:ef:00:01")])
    findings = detect_suspicious_oui(snap)
    assert len(findings) == 1
    assert findings[0].rule_id == RULE_SUSPICIOUS_OUI
    assert findings[0].severity is Severity.LOW
    assert findings[0].macs == ["de:ad:be:ef:00:01"]


def test_suspicious_oui_ignores_globally_administered():
    snap = make_snapshot(
        [
            ("192.168.1.1", "3c:22:fb:11:22:33"),
            ("192.168.1.2", "00:1a:2b:3c:4d:5e"),
        ]
    )
    assert detect_suspicious_oui(snap) == []


def test_suspicious_oui_dedupes_by_mac():
    snap = make_snapshot(
        [
            ("192.168.1.1", "de:ad:be:ef:00:01"),
            ("192.168.1.2", "de:ad:be:ef:00:01"),
        ]
    )
    assert len(detect_suspicious_oui(snap)) == 1


# --------------------------------------------------------------------------- #
# run_all ordering / integration                                             #
# --------------------------------------------------------------------------- #
def test_run_all_sorted_by_severity_desc():
    snap = make_snapshot(
        [
            ("192.168.1.20", "a4:83:e7:aa:bb:cc"),
            ("192.168.1.20", "de:ad:be:ef:00:01"),  # conflict CRITICAL + LOW oui
        ]
    )
    findings = run_all([snap])
    severities = [f.severity.value for f in findings]
    assert severities == sorted(severities, reverse=True)
    # CRITICAL conflict first, LOW suspicious_oui last.
    assert findings[0].rule_id == RULE_IP_CONFLICT
    assert findings[-1].rule_id == RULE_SUSPICIOUS_OUI


def test_run_all_deterministic_ordering_is_stable():
    snap = make_snapshot(
        [
            ("192.168.1.20", "a4:83:e7:aa:bb:cc"),
            ("192.168.1.20", "de:ad:be:ef:00:01"),
        ]
    )
    a = [f.sort_key() for f in run_all([snap])]
    b = [f.sort_key() for f in run_all([snap])]
    assert a == b


def test_run_all_respects_no_oui_flag():
    snap = make_snapshot([("192.168.1.20", "de:ad:be:ef:00:01")])
    with_oui = run_all([snap], check_oui=True)
    without_oui = run_all([snap], check_oui=False)
    assert any(f.rule_id == RULE_SUSPICIOUS_OUI for f in with_oui)
    assert all(f.rule_id != RULE_SUSPICIOUS_OUI for f in without_oui)
