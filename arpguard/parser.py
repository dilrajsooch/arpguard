"""Parsing and normalization helpers for ARP snapshots.

Supports two input formats:

* ``arp -a`` style text (macOS/BSD and Linux variants).
* CSV with header ``ip,mac,interface,timestamp`` (timestamp optional).

MAC addresses are normalized to lowercase colon-separated form. Dash-separated
and Cisco dotted (``aabb.ccdd.eeff``) inputs are accepted. Blank lines, comments
(``#``) and incomplete entries are skipped.
"""

from __future__ import annotations

import csv
import io
import os
import re
from typing import List, Optional

from arpguard.models import ArpEntry, Snapshot

# Matches a bare MAC in colon, dash, or Cisco-dotted notation.
_MAC_RE = re.compile(
    r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}"
    r"|(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}"
)

# Matches an IP address inside parentheses: "(192.168.1.1)".
_IP_PAREN_RE = re.compile(r"\(([0-9a-fA-F:.]+)\)")

# Matches "on <iface>" segments in arp -a output.
_IFACE_RE = re.compile(r"\bon\s+([A-Za-z0-9_.:-]+)")


class ParseError(ValueError):
    """Raised when input cannot be parsed into ARP entries."""


def normalize_mac(raw: str) -> str:
    """Normalize a MAC address to lowercase colon-separated form.

    Accepts colon (``aa:bb:cc:dd:ee:ff``), dash (``aa-bb-cc-dd-ee-ff``) and
    Cisco dotted (``aabb.ccdd.eeff``) notations.

    Args:
        raw: The raw MAC string.

    Returns:
        The MAC normalized as ``aa:bb:cc:dd:ee:ff``.

    Raises:
        ParseError: If ``raw`` does not contain 12 hex digits.
    """
    hex_only = re.sub(r"[^0-9a-fA-F]", "", raw)
    if len(hex_only) != 12:
        raise ParseError("invalid MAC address: {0!r}".format(raw))
    hex_only = hex_only.lower()
    return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))


def is_locally_administered(mac: str) -> bool:
    """Return ``True`` if the MAC has the locally-administered bit set.

    The locally-administered bit is the second-least-significant bit of the
    first octet. Locally-administered addresses are commonly used by randomized
    or virtual/spoofed interfaces.

    Args:
        mac: A MAC address in any accepted notation.

    Returns:
        ``True`` if the locally-administered bit is set, else ``False``.
    """
    normalized = normalize_mac(mac)
    first_octet = int(normalized.split(":")[0], 16)
    return bool(first_octet & 0b00000010)


def is_multicast(mac: str) -> bool:
    """Return ``True`` if the MAC has the multicast/group bit set.

    Args:
        mac: A MAC address in any accepted notation.

    Returns:
        ``True`` if the least-significant bit of the first octet is set.
    """
    normalized = normalize_mac(mac)
    first_octet = int(normalized.split(":")[0], 16)
    return bool(first_octet & 0b00000001)


def _is_incomplete(line: str) -> bool:
    """Return ``True`` if the line represents an incomplete ARP entry."""
    lowered = line.lower()
    return "incomplete" in lowered or "<incomplete>" in lowered


def parse_arp_text(text: str) -> List[ArpEntry]:
    """Parse ``arp -a`` style text into a list of :class:`ArpEntry`.

    Handles both macOS/BSD lines such as::

        gateway (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]

    and Linux lines such as::

        ? (192.168.1.5) at 11:22:33:44:55:66 [ether] on eth0

    Blank lines, comments (``#``) and incomplete entries are skipped.

    Args:
        text: The raw text content.

    Returns:
        A list of parsed ARP entries in file order.
    """
    entries: List[ArpEntry] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if _is_incomplete(line):
            continue

        mac_match = _MAC_RE.search(line)
        ip_match = _IP_PAREN_RE.search(line)
        if not mac_match or not ip_match:
            continue

        try:
            mac = normalize_mac(mac_match.group(0))
        except ParseError:
            continue

        ip = ip_match.group(1)
        iface_match = _IFACE_RE.search(line)
        interface = iface_match.group(1) if iface_match else None

        entries.append(ArpEntry(ip=ip, mac=mac, interface=interface))
    return entries


def parse_csv(text: str) -> List[ArpEntry]:
    """Parse CSV text with header ``ip,mac,interface,timestamp``.

    The ``interface`` and ``timestamp`` columns are optional. Rows whose MAC is
    blank, ``incomplete``, or otherwise invalid are skipped, as are comment rows
    beginning with ``#``.

    Args:
        text: The raw CSV content (including header row).

    Returns:
        A list of parsed ARP entries in file order.

    Raises:
        ParseError: If the header does not contain ``ip`` and ``mac`` columns.
    """
    stripped = text.lstrip("﻿")
    # M1 fix: csv.DictReader treats the very first physical line as the header,
    # so leading blank lines or ``#`` comments would be mistaken for the header
    # row. Skip them here so the real ``ip,mac,...`` header is used.
    lines = stripped.splitlines()
    start = 0
    for start, raw_line in enumerate(lines):
        stripped_line = raw_line.strip()
        if stripped_line and not stripped_line.startswith("#"):
            break
    else:
        # No non-blank / non-comment line found.
        return []
    body = "\n".join(lines[start:])
    reader = csv.DictReader(io.StringIO(body))
    if reader.fieldnames is None:
        return []

    normalized_fields = [f.strip().lower() for f in reader.fieldnames]
    if "ip" not in normalized_fields or "mac" not in normalized_fields:
        raise ParseError(
            "CSV header must include 'ip' and 'mac' columns; got {0!r}".format(
                reader.fieldnames
            )
        )

    def get(row: dict, key: str) -> Optional[str]:
        for actual in row:
            if actual is not None and actual.strip().lower() == key:
                value = row[actual]
                return value.strip() if isinstance(value, str) else value
        return None

    entries: List[ArpEntry] = []
    for row in reader:
        ip = get(row, "ip")
        mac_raw = get(row, "mac")
        if not ip or ip.startswith("#") or not mac_raw:
            continue
        if _is_incomplete(mac_raw):
            continue
        try:
            mac = normalize_mac(mac_raw)
        except ParseError:
            continue
        interface = get(row, "interface") or None
        timestamp = get(row, "timestamp") or None
        entries.append(
            ArpEntry(ip=ip, mac=mac, interface=interface, timestamp=timestamp)
        )
    return entries


def _looks_like_csv(text: str) -> bool:
    """Heuristically decide whether ``text`` is CSV rather than arp -a output."""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        lowered = line.lower()
        return "," in line and "ip" in lowered and "mac" in lowered
    return False


def parse_text(text: str, filename: str = "") -> List[ArpEntry]:
    """Parse text content, auto-detecting CSV vs. ``arp -a`` format.

    Args:
        text: The raw file content.
        filename: Optional filename used to bias format detection (``.csv``).

    Returns:
        A list of parsed ARP entries.
    """
    if filename.lower().endswith(".csv") or _looks_like_csv(text):
        return parse_csv(text)
    return parse_arp_text(text)


def load_snapshot(path: str, index: int = 0, label: Optional[str] = None) -> Snapshot:
    """Load a single :class:`Snapshot` from a file on disk.

    The format (CSV vs. ``arp -a``) is auto-detected from the extension and
    content.

    Args:
        path: Path to the snapshot file.
        index: 0-based position of this snapshot in a sequence.
        label: Optional label; defaults to the file's basename.

    Returns:
        A populated :class:`Snapshot`.
    """
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    entries = parse_text(text, filename=path)
    snapshot_label = label if label is not None else os.path.basename(path)
    return Snapshot(entries=entries, label=snapshot_label, index=index)


def load_snapshots(paths: List[str]) -> List[Snapshot]:
    """Load multiple snapshots preserving argument order and assigning indices.

    Args:
        paths: Ordered list of file paths.

    Returns:
        A list of :class:`Snapshot` objects with sequential indices.
    """
    return [load_snapshot(path, index=i) for i, path in enumerate(paths)]
