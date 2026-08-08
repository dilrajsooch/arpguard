# ARPGuard Roadmap

ARPGuard today is a deliberately small, offline, snapshot-analysis tool. The
items below are the natural next steps toward a fuller ARP/MITM monitoring
capability. They are roughly ordered from lowest to highest effort; none are
committed dates.

## Near term

- **Live polling mode.** A `arpguard monitor` subcommand that periodically shells
  out to `arp -a` / `ip neigh` (or reads `/proc/net/arp`), diffs successive
  reads, and runs the existing detectors continuously — turning the batch
  analyzer into a lightweight daemon without changing the detection core.
- **OUI vendor-database lookup.** Enrich `suspicious_oui` findings by resolving
  the OUI prefix against an offline IEEE vendor list, so reports show the claimed
  manufacturer and can distinguish genuinely-random MACs from known virtual NIC
  ranges (VMware, Docker, etc.).
- **Allowlist of known-good bindings.** Let operators supply a file of trusted
  IP↔MAC pairs so expected static bindings (gateways, servers) suppress
  false positives and any deviation from the baseline is flagged explicitly.

## Mid term

- **Streaming / JSON-lines input.** Accept syslog and JSON-lines on stdin so the
  detector can run as a stage in an existing log pipeline rather than only over
  files on disk.
- **Alerting integrations.** Emit desktop notifications and POST findings to a
  SIEM webhook / Slack, gated by severity, when running in monitor mode.
- **Suricata / Zeek log ingestion.** Parse Zeek `notice`/`conn` and Suricata
  EVE JSON to corroborate ARP anomalies with observed flows, adding context to
  gateway-change and flood findings.

## Longer term

- **IPv6 NDP spoofing support.** Extend the model and detectors to Neighbor
  Discovery Protocol (neighbor cache, router advertisements) so the same
  heuristics cover IPv6 MITM, not just IPv4 ARP.
- **PyPI packaging.** Publish a versioned wheel to PyPI (`pip install arpguard`)
  with the console script, wheels tested across the existing CI matrix.
