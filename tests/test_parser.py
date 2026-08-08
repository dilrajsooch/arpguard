"""Tests for arpguard.parser: normalization, ARP text, CSV and auto-detection."""

from __future__ import annotations

import pytest

from arpguard.parser import (
    ParseError,
    is_locally_administered,
    is_multicast,
    normalize_mac,
    parse_arp_text,
    parse_csv,
    parse_text,
)


# --------------------------------------------------------------------------- #
# normalize_mac                                                               #
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "raw",
    [
        "aa:bb:cc:dd:ee:ff",
        "AA:BB:CC:DD:EE:FF",
        "aa-bb-cc-dd-ee-ff",
        "AA-BB-CC-DD-EE-FF",
        "aabb.ccdd.eeff",
        "AABB.CCDD.EEFF",
    ],
)
def test_normalize_mac_accepts_all_notations(raw):
    assert normalize_mac(raw) == "aa:bb:cc:dd:ee:ff"


def test_normalize_mac_is_lowercase_colon_form():
    assert normalize_mac("DE-AD-BE-EF-00-01") == "de:ad:be:ef:00:01"


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "not-a-mac",
        "aa:bb:cc:dd:ee",          # too short (10 hex)
        "aa:bb:cc:dd:ee:ff:00",    # too long (14 hex)
        "zz:bb:cc:dd:ee:ff",       # non-hex digits
        "12345",
    ],
)
def test_normalize_mac_rejects_invalid(bad):
    with pytest.raises(ParseError):
        normalize_mac(bad)


def test_parse_error_is_value_error_subclass():
    assert issubclass(ParseError, ValueError)


# --------------------------------------------------------------------------- #
# locally-administered / multicast bits                                       #
# --------------------------------------------------------------------------- #
def test_is_locally_administered_true_when_bit_set():
    # 0xde -> ...1_0 => 0x02 bit set.
    assert is_locally_administered("de:ad:be:ef:00:01") is True


def test_is_locally_administered_false_when_bit_clear():
    # 0x3c and 0x00 have the 0x02 bit clear.
    assert is_locally_administered("3c:22:fb:11:22:33") is False
    assert is_locally_administered("00:1a:2b:3c:4d:5e") is False


@pytest.mark.parametrize(
    "first_octet_hex,expected",
    [
        ("02", True),   # exactly the locally-administered bit
        ("00", False),
        ("06", True),   # 0x04 | 0x02
        ("04", False),  # only 0x04, not 0x02
    ],
)
def test_is_locally_administered_bit_isolated(first_octet_hex, expected):
    mac = "{0}:00:00:00:00:00".format(first_octet_hex)
    assert is_locally_administered(mac) is expected


def test_is_multicast_bit():
    assert is_multicast("01:00:5e:00:00:01") is True
    assert is_multicast("00:1a:2b:3c:4d:5e") is False


# --------------------------------------------------------------------------- #
# parse_arp_text                                                              #
# --------------------------------------------------------------------------- #
def test_parse_arp_text_macos_style():
    text = (
        "gateway (192.168.1.1) at 3c:22:fb:11:22:33 on en0 ifscope [ethernet]\n"
        "laptop (192.168.1.20) at a4:83:e7:aa:bb:cc on en0 ifscope [ethernet]\n"
    )
    entries = parse_arp_text(text)
    assert [(e.ip, e.mac, e.interface) for e in entries] == [
        ("192.168.1.1", "3c:22:fb:11:22:33", "en0"),
        ("192.168.1.20", "a4:83:e7:aa:bb:cc", "en0"),
    ]


def test_parse_arp_text_linux_style():
    text = "? (192.168.1.10) at 00:1a:2b:3c:4d:5e [ether] on eth0\n"
    entries = parse_arp_text(text)
    assert len(entries) == 1
    assert entries[0].ip == "192.168.1.10"
    assert entries[0].mac == "00:1a:2b:3c:4d:5e"
    assert entries[0].interface == "eth0"


def test_parse_arp_text_skips_blank_comment_and_incomplete():
    text = (
        "# a comment line\n"
        "\n"
        "   \n"
        "? (192.168.1.99) at (incomplete) on en0 ifscope [ethernet]\n"
        "gateway (192.168.1.1) at 3c:22:fb:11:22:33 on en0 ifscope [ethernet]\n"
    )
    entries = parse_arp_text(text)
    assert len(entries) == 1
    assert entries[0].ip == "192.168.1.1"


def test_parse_arp_text_normalizes_dashed_mac():
    text = "host (10.0.0.5) at de-ad-be-ef-00-99 on eth0\n"
    entries = parse_arp_text(text)
    assert entries[0].mac == "de:ad:be:ef:00:99"


# --------------------------------------------------------------------------- #
# parse_csv                                                                   #
# --------------------------------------------------------------------------- #
def test_parse_csv_basic():
    text = (
        "ip,mac,interface,timestamp\n"
        "192.168.1.1,de-ad-be-ef-00-99,eth0,2026-08-07T09:00:00\n"
        "192.168.1.10,dead.beef.0099,eth0,2026-08-07T09:00:01\n"
    )
    entries = parse_csv(text)
    assert [(e.ip, e.mac) for e in entries] == [
        ("192.168.1.1", "de:ad:be:ef:00:99"),
        ("192.168.1.10", "de:ad:be:ef:00:99"),
    ]
    assert entries[0].interface == "eth0"
    assert entries[0].timestamp == "2026-08-07T09:00:00"


def test_parse_csv_leading_comment_regression_M1():
    """M1: CSV starting with blank/comment lines must still find the header."""
    text = (
        "# capture exported 2026-08-07\n"
        "\n"
        "ip,mac,interface\n"
        "192.168.1.1,3c:22:fb:11:22:33,en0\n"
    )
    entries = parse_csv(text)
    assert len(entries) == 1
    assert entries[0].ip == "192.168.1.1"
    assert entries[0].mac == "3c:22:fb:11:22:33"
    assert entries[0].interface == "en0"


def test_parse_csv_skips_incomplete_and_comment_and_blank_rows():
    text = (
        "ip,mac,interface,timestamp\n"
        "192.168.1.99,(incomplete),eth0,2026-08-07T09:00:07\n"
        "#192.168.1.5,aa:bb:cc:dd:ee:ff,eth0,t\n"
        ",,,\n"
        "192.168.1.1,3c:22:fb:11:22:33,eth0,t\n"
    )
    entries = parse_csv(text)
    assert [e.ip for e in entries] == ["192.168.1.1"]


def test_parse_csv_skips_invalid_mac_rows():
    text = (
        "ip,mac\n"
        "192.168.1.1,zz:zz:zz:zz:zz:zz\n"
        "192.168.1.2,3c:22:fb:11:22:33\n"
    )
    entries = parse_csv(text)
    assert [e.ip for e in entries] == ["192.168.1.2"]


def test_parse_csv_missing_required_columns_raises():
    with pytest.raises(ParseError):
        parse_csv("host,hwaddr\nfoo,bar\n")


def test_parse_csv_empty_returns_empty_list():
    assert parse_csv("") == []
    assert parse_csv("# only comments\n\n") == []


def test_parse_csv_optional_columns_absent():
    entries = parse_csv("ip,mac\n192.168.1.1,3c:22:fb:11:22:33\n")
    assert entries[0].interface is None
    assert entries[0].timestamp is None


# --------------------------------------------------------------------------- #
# parse_text auto-detection                                                   #
# --------------------------------------------------------------------------- #
def test_parse_text_detects_csv_by_extension():
    text = "ip,mac\n192.168.1.1,3c:22:fb:11:22:33\n"
    entries = parse_text(text, filename="snap.csv")
    assert entries[0].ip == "192.168.1.1"


def test_parse_text_detects_csv_by_content():
    text = "ip,mac,interface\n192.168.1.1,3c:22:fb:11:22:33,en0\n"
    entries = parse_text(text)
    assert entries[0].mac == "3c:22:fb:11:22:33"


def test_parse_text_detects_arp_text():
    text = "gateway (192.168.1.1) at 3c:22:fb:11:22:33 on en0\n"
    entries = parse_text(text)
    assert entries[0].ip == "192.168.1.1"
    assert entries[0].interface == "en0"


def test_parse_text_csv_detection_ignores_leading_comments():
    text = "# header comment\nip,mac\n192.168.1.1,3c:22:fb:11:22:33\n"
    entries = parse_text(text)
    assert entries[0].ip == "192.168.1.1"
