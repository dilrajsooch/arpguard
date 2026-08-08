"""Core data models for ARPGuard.

This module defines the immutable/value data structures used throughout the
package: :class:`Severity`, :class:`ArpEntry`, :class:`Snapshot`, and
:class:`Finding`.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Dict, List, Optional


class Severity(enum.Enum):
    """Ordered severity levels for findings.

    The integer value encodes the ordering (higher is more severe) so findings
    can be sorted deterministically.
    """

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:
        """Return the lowercase label (e.g. ``"high"``)."""
        return self.name.lower()

    @property
    def label(self) -> str:
        """Return the lowercase severity label."""
        return self.name.lower()


@dataclass(frozen=True)
class ArpEntry:
    """A single IP-to-MAC binding parsed from an ARP snapshot.

    Attributes:
        ip: The IPv4 (or IPv6) address as a string.
        mac: The hardware address, normalized to lowercase colon form.
        interface: The network interface the binding was seen on, if known.
        timestamp: Optional timestamp string associated with the entry.
    """

    ip: str
    mac: str
    interface: Optional[str] = None
    timestamp: Optional[str] = None

    def to_dict(self) -> Dict[str, Optional[str]]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "ip": self.ip,
            "mac": self.mac,
            "interface": self.interface,
            "timestamp": self.timestamp,
        }


@dataclass
class Snapshot:
    """An ordered collection of ARP entries captured at one point in time.

    Attributes:
        entries: The parsed ARP entries in the snapshot.
        label: A human-readable label (typically the source filename).
        index: Position of the snapshot within a sequence (0-based).
    """

    entries: List[ArpEntry] = field(default_factory=list)
    label: str = ""
    index: int = 0

    def __len__(self) -> int:
        """Return the number of entries in the snapshot."""
        return len(self.entries)

    def __iter__(self):
        """Iterate over the snapshot's entries."""
        return iter(self.entries)

    def macs_for_ip(self, ip: str) -> List[str]:
        """Return every distinct MAC bound to ``ip`` preserving first-seen order."""
        seen: List[str] = []
        for entry in self.entries:
            if entry.ip == ip and entry.mac not in seen:
                seen.append(entry.mac)
        return seen

    def ips_for_mac(self, mac: str) -> List[str]:
        """Return every distinct IP claimed by ``mac`` preserving first-seen order."""
        seen: List[str] = []
        for entry in self.entries:
            if entry.mac == mac and entry.ip not in seen:
                seen.append(entry.ip)
        return seen


@dataclass(frozen=True)
class Finding:
    """A single detection result produced by a detector.

    Attributes:
        rule_id: Stable identifier of the rule that produced the finding.
        severity: The :class:`Severity` of the finding.
        message: Human-readable description of the issue.
        ips: IP addresses involved in the finding.
        macs: MAC addresses involved in the finding.
        snapshot_index: Index of the snapshot (or -1 for cross-snapshot rules).
        snapshot_label: Label of the snapshot the finding relates to.
    """

    rule_id: str
    severity: Severity
    message: str
    ips: List[str] = field(default_factory=list)
    macs: List[str] = field(default_factory=list)
    snapshot_index: int = -1
    snapshot_label: str = ""

    @property
    def primary_ip(self) -> str:
        """Return the first involved IP or an empty string for sorting."""
        return self.ips[0] if self.ips else ""

    def sort_key(self):
        """Return a deterministic sort key.

        Findings are ordered by descending severity, then rule id, then the
        primary IP address.
        """
        return (-self.severity.value, self.rule_id, self.primary_ip)

    def to_dict(self) -> Dict[str, object]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.label,
            "message": self.message,
            "ips": list(self.ips),
            "macs": list(self.macs),
            "snapshot_index": self.snapshot_index,
            "snapshot_label": self.snapshot_label,
        }
