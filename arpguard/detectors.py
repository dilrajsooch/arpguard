"""Detection rules for ARPGuard.

Each detector is a pure function taking snapshot(s) plus configuration and
returning a list of :class:`~arpguard.models.Finding`. Detectors never mutate
their inputs, which keeps them trivial to unit-test.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from arpguard.models import Finding, Severity, Snapshot
from arpguard.parser import is_locally_administered

# Default threshold for the mac_flood detector.
DEFAULT_FLOOD_THRESHOLD = 5

# Rule identifiers.
RULE_IP_CONFLICT = "ip_conflict"
RULE_MAC_FLOOD = "mac_flood"
RULE_GATEWAY_MAC_CHANGE = "gateway_mac_change"
RULE_SUSPICIOUS_OUI = "suspicious_oui"


def detect_ip_conflicts(snapshot: Snapshot) -> List[Finding]:
    """Detect IPs mapped to two or more different MACs within a snapshot.

    This is the classic signature of ARP cache poisoning: an attacker answers
    ARP requests for a victim IP, so the cache holds conflicting bindings.

    Args:
        snapshot: The snapshot to inspect.

    Returns:
        One :class:`Finding` per conflicting IP.
    """
    findings: List[Finding] = []
    ip_to_macs: Dict[str, List[str]] = {}
    for entry in snapshot.entries:
        macs = ip_to_macs.setdefault(entry.ip, [])
        if entry.mac not in macs:
            macs.append(entry.mac)

    for ip in sorted(ip_to_macs):
        macs = ip_to_macs[ip]
        if len(macs) >= 2:
            findings.append(
                Finding(
                    rule_id=RULE_IP_CONFLICT,
                    severity=Severity.CRITICAL,
                    message=(
                        "IP {ip} maps to {n} different MACs ({macs}) — "
                        "possible ARP cache poisoning.".format(
                            ip=ip, n=len(macs), macs=", ".join(sorted(macs))
                        )
                    ),
                    ips=[ip],
                    macs=sorted(macs),
                    snapshot_index=snapshot.index,
                    snapshot_label=snapshot.label,
                )
            )
    return findings


def detect_mac_flood(
    snapshot: Snapshot, threshold: int = DEFAULT_FLOOD_THRESHOLD
) -> List[Finding]:
    """Detect a single MAC claiming an unusually large number of IPs.

    A single MAC bound to many IPs can indicate gratuitous-ARP flooding or a
    host positioned as a MITM gateway.

    Args:
        snapshot: The snapshot to inspect.
        threshold: Minimum distinct IP count to flag (inclusive).

    Returns:
        One :class:`Finding` per offending MAC.
    """
    findings: List[Finding] = []
    mac_to_ips: Dict[str, List[str]] = {}
    for entry in snapshot.entries:
        ips = mac_to_ips.setdefault(entry.mac, [])
        if entry.ip not in ips:
            ips.append(entry.ip)

    for mac in sorted(mac_to_ips):
        ips = mac_to_ips[mac]
        if len(ips) >= threshold:
            findings.append(
                Finding(
                    rule_id=RULE_MAC_FLOOD,
                    severity=Severity.HIGH,
                    message=(
                        "MAC {mac} claims {n} IPs (threshold {t}) — "
                        "possible ARP flooding / MITM gateway.".format(
                            mac=mac, n=len(ips), t=threshold
                        )
                    ),
                    ips=sorted(ips),
                    macs=[mac],
                    snapshot_index=snapshot.index,
                    snapshot_label=snapshot.label,
                )
            )
    return findings


def detect_gateway_change(
    snapshots: List[Snapshot], gateway_ip: Optional[str]
) -> List[Finding]:
    """Detect the gateway's MAC changing across sequential snapshots.

    A changing gateway MAC is a strong indicator that an attacker has inserted
    themselves between hosts and the router.

    Args:
        snapshots: Snapshots in chronological order.
        gateway_ip: The IP address designated as the gateway. If ``None`` or
            empty, no findings are produced.

    Returns:
        One :class:`Finding` per observed MAC transition on the gateway IP.
    """
    if not gateway_ip:
        return []

    findings: List[Finding] = []
    previous_mac: Optional[str] = None
    previous_snapshot: Optional[Snapshot] = None

    for snapshot in snapshots:
        # macs_for_ip compares IPs by exact string equality (no CIDR/subnet
        # logic) and preserves first-seen order, so macs[0] is the first MAC
        # observed for the gateway IP in this snapshot. We deliberately use that
        # first-seen MAC as the canonical binding for the snapshot.
        macs = snapshot.macs_for_ip(gateway_ip)
        if not macs:
            continue
        current_mac = macs[0]
        if previous_mac is not None and current_mac != previous_mac:
            findings.append(
                Finding(
                    rule_id=RULE_GATEWAY_MAC_CHANGE,
                    severity=Severity.CRITICAL,
                    message=(
                        "Gateway {ip} MAC changed from {old} (snapshot "
                        "'{old_label}') to {new} (snapshot '{new_label}') — "
                        "strong MITM indicator.".format(
                            ip=gateway_ip,
                            old=previous_mac,
                            old_label=(
                                previous_snapshot.label
                                if previous_snapshot
                                else ""
                            ),
                            new=current_mac,
                            new_label=snapshot.label,
                        )
                    ),
                    ips=[gateway_ip],
                    macs=[previous_mac, current_mac],
                    snapshot_index=snapshot.index,
                    snapshot_label=snapshot.label,
                )
            )
        previous_mac = current_mac
        previous_snapshot = snapshot
    return findings


def detect_suspicious_oui(snapshot: Snapshot) -> List[Finding]:
    """Flag MACs whose OUI suggests a randomized or locally-administered address.

    This lightweight, offline heuristic flags addresses with the
    locally-administered bit set (commonly used by randomized or spoofed
    interfaces). No network lookups are performed.

    Args:
        snapshot: The snapshot to inspect.

    Returns:
        One :class:`Finding` per distinct suspicious MAC.
    """
    findings: List[Finding] = []
    seen: List[str] = []
    for entry in snapshot.entries:
        if entry.mac in seen:
            continue
        seen.append(entry.mac)
        try:
            local = is_locally_administered(entry.mac)
        except ValueError:
            continue
        if local:
            findings.append(
                Finding(
                    rule_id=RULE_SUSPICIOUS_OUI,
                    severity=Severity.LOW,
                    message=(
                        "MAC {mac} (IP {ip}) is locally-administered — "
                        "possible randomized/spoofed address.".format(
                            mac=entry.mac, ip=entry.ip
                        )
                    ),
                    ips=[entry.ip],
                    macs=[entry.mac],
                    snapshot_index=snapshot.index,
                    snapshot_label=snapshot.label,
                )
            )
    return findings


def run_all(
    snapshots: List[Snapshot],
    gateway_ip: Optional[str] = None,
    flood_threshold: int = DEFAULT_FLOOD_THRESHOLD,
    check_oui: bool = True,
) -> List[Finding]:
    """Run every detector over the provided snapshots.

    Per-snapshot detectors run against each snapshot; the gateway detector runs
    across the whole sequence. Results are returned in deterministic order
    (severity desc, then rule id, then primary IP).

    Args:
        snapshots: Snapshots in chronological order.
        gateway_ip: Optional designated gateway IP for the gateway detector.
        flood_threshold: Threshold for the mac_flood detector.
        check_oui: Whether to run the suspicious-OUI heuristic.

    Returns:
        A sorted list of findings.
    """
    findings: List[Finding] = []
    for snapshot in snapshots:
        findings.extend(detect_ip_conflicts(snapshot))
        findings.extend(detect_mac_flood(snapshot, threshold=flood_threshold))
        if check_oui:
            findings.extend(detect_suspicious_oui(snapshot))
    findings.extend(detect_gateway_change(snapshots, gateway_ip))

    findings.sort(key=lambda f: f.sort_key())
    return findings
