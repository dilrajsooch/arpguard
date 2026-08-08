"""ARPGuard — offline ARP spoofing / MITM detector.

ARPGuard ingests ARP-table snapshots (``arp -a`` style text or CSV) and flags
evidence of ARP cache poisoning and man-in-the-middle activity without any live
packet capture or root privileges. This makes the analysis deterministic and
fully unit-testable.

Public API::

    from arpguard import Analyzer, AnalyzerConfig
    from arpguard import ArpEntry, Snapshot, Finding, Severity
"""

from arpguard.models import ArpEntry, Snapshot, Finding, Severity
from arpguard.engine import Analyzer, AnalyzerConfig

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "ArpEntry",
    "Snapshot",
    "Finding",
    "Severity",
    "Analyzer",
    "AnalyzerConfig",
]
