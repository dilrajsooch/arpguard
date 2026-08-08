"""Tests for arpguard.cli covering exit codes and output formats."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from arpguard.cli import main


# --------------------------------------------------------------------------- #
# Exit codes                                                                  #
# --------------------------------------------------------------------------- #
def test_exit_0_on_clean_sample(sample_data, capsys):
    code = main(["scan", str(sample_data / "clean_snapshot.txt")])
    assert code == 0
    out = capsys.readouterr().out
    assert "OK" in out


def test_exit_1_on_poisoned_sample(sample_data, capsys):
    code = main(["scan", str(sample_data / "poisoned_snapshot.txt")])
    assert code == 1
    out = capsys.readouterr().out
    assert "finding" in out.lower()


def test_exit_2_no_subcommand(capsys):
    code = main([])
    assert code == 2


def test_exit_2_bad_path(tmp_path, capsys):
    missing = tmp_path / "does_not_exist.txt"
    code = main(["scan", str(missing)])
    assert code == 2
    err = capsys.readouterr().err
    assert "error" in err.lower()


@pytest.mark.parametrize("bad_threshold", ["0", "-1", "-5"])
def test_exit_2_invalid_flood_threshold(sample_data, bad_threshold, capsys):
    code = main(
        [
            "scan",
            str(sample_data / "clean_snapshot.txt"),
            "--flood-threshold",
            bad_threshold,
        ]
    )
    assert code == 2
    err = capsys.readouterr().err
    assert "flood-threshold" in err


def test_exit_2_on_non_utf8_file_regression_M2(tmp_path, capsys):
    """M2: a non-UTF8 file must yield a clean exit 2, not a traceback."""
    bad = tmp_path / "binary.txt"
    bad.write_bytes(b"\xff\xfe\x00\x81\x82 not utf8 \xff")
    code = main(["scan", str(bad)])
    assert code == 2
    err = capsys.readouterr().err
    assert "error" in err.lower()


def test_valid_flood_threshold_is_accepted(sample_data, capsys):
    code = main(
        [
            "scan",
            str(sample_data / "clean_snapshot.txt"),
            "--flood-threshold",
            "2",
        ]
    )
    assert code == 0


# --------------------------------------------------------------------------- #
# Output formats                                                              #
# --------------------------------------------------------------------------- #
def test_json_output_is_valid_json(sample_data, capsys):
    code = main(
        ["scan", str(sample_data / "poisoned_snapshot.txt"), "--format", "json"]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool"] == "arpguard"
    assert payload["finding_count"] >= 1
    assert isinstance(payload["findings"], list)


def test_text_output_format(sample_data, capsys):
    code = main(
        ["scan", str(sample_data / "poisoned_snapshot.txt"), "--format", "text"]
    )
    assert code == 1
    out = capsys.readouterr().out
    assert "[CRITICAL]" in out
    assert "snapshot:" in out


def test_json_clean_reports_zero_findings(sample_data, capsys):
    code = main(
        ["scan", str(sample_data / "clean_snapshot.txt"), "--format", "json"]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["finding_count"] == 0
    assert payload["findings"] == []


def test_gateway_flag_detects_change(sample_data, capsys):
    code = main(
        [
            "scan",
            str(sample_data / "gateway_t1.txt"),
            str(sample_data / "gateway_t2.txt"),
            "--gateway",
            "192.168.1.1",
            "--format",
            "json",
        ]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    rule_ids = {f["rule_id"] for f in payload["findings"]}
    assert "gateway_mac_change" in rule_ids


# --------------------------------------------------------------------------- #
# Subprocess: python -m arpguard end-to-end                                   #
# --------------------------------------------------------------------------- #
def test_python_m_arpguard_clean(sample_data):
    result = subprocess.run(
        [sys.executable, "-m", "arpguard", "scan", str(sample_data / "clean_snapshot.txt")],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "OK" in result.stdout


def test_python_m_arpguard_poisoned(sample_data):
    result = subprocess.run(
        [sys.executable, "-m", "arpguard", "scan", str(sample_data / "poisoned_snapshot.txt")],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1


def test_python_m_arpguard_no_args_exit_2():
    result = subprocess.run(
        [sys.executable, "-m", "arpguard"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
