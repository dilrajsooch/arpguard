"""Shared pytest fixtures and helpers for the ARPGuard test suite."""

from __future__ import annotations

from pathlib import Path

import pytest

# Directory holding the committed example snapshots used across the suite.
SAMPLE_DATA = Path(__file__).resolve().parent.parent / "sample_data"


@pytest.fixture
def sample_data() -> Path:
    """Return the path to the repository's ``sample_data`` directory."""
    return SAMPLE_DATA


def make_snapshot(entries, label="snap", index=0):
    """Build a :class:`~arpguard.models.Snapshot` from ``(ip, mac)`` pairs."""
    from arpguard.models import ArpEntry, Snapshot

    arp_entries = [ArpEntry(ip=ip, mac=mac) for ip, mac in entries]
    return Snapshot(entries=arp_entries, label=label, index=index)
