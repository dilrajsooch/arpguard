"""High-level analysis engine tying parsing, configuration and detectors together."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from arpguard import detectors
from arpguard.detectors import DEFAULT_FLOOD_THRESHOLD
from arpguard.models import Finding, Snapshot
from arpguard.parser import load_snapshots


@dataclass
class AnalyzerConfig:
    """Configuration for an :class:`Analyzer`.

    Attributes:
        gateway_ip: The designated gateway IP for the gateway-change detector.
        flood_threshold: Distinct-IP threshold for the mac_flood detector.
        check_oui: Whether to run the suspicious-OUI heuristic.
    """

    gateway_ip: Optional[str] = None
    flood_threshold: int = DEFAULT_FLOOD_THRESHOLD
    check_oui: bool = True


class Analyzer:
    """Orchestrates loading snapshots and running detection rules."""

    def __init__(self, config: Optional[AnalyzerConfig] = None) -> None:
        """Initialize the analyzer.

        Args:
            config: Optional configuration; defaults are used when omitted.
        """
        self.config = config or AnalyzerConfig()

    def analyze(self, snapshots: List[Snapshot]) -> List[Finding]:
        """Run all detectors against pre-loaded snapshots.

        Args:
            snapshots: Snapshots in chronological order.

        Returns:
            A deterministically-sorted list of findings.
        """
        return detectors.run_all(
            snapshots,
            gateway_ip=self.config.gateway_ip,
            flood_threshold=self.config.flood_threshold,
            check_oui=self.config.check_oui,
        )

    def analyze_files(self, paths: List[str]) -> List[Finding]:
        """Load snapshots from disk and analyze them.

        Args:
            paths: Ordered list of snapshot file paths.

        Returns:
            A deterministically-sorted list of findings.
        """
        snapshots = load_snapshots(paths)
        return self.analyze(snapshots)
