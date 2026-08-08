# ARPGuard — ARP Spoofing / MITM Detector

Offline, stdlib-only Python tooling that reads ARP-table snapshots and flags the telltale artifacts of ARP cache poisoning and man-in-the-middle attacks.

## The security problem

ARP has no authentication. Any host on a LAN can answer an ARP request for any IP, so an attacker can quietly bind a victim's IP to their own MAC, poison neighbor caches, and sit invisibly in the middle of otherwise-trusted traffic. Because the attack lives in layer-2 state rather than in application logs, it is easy to miss and hard to prove after the fact.

ARPGuard gives defenders a deterministic, offline, root-free way to spot that state. Instead of sniffing live traffic, it ingests point-in-time ARP-table snapshots (`arp -a` output or CSV exports) and looks for the structural anomalies that spoofing leaves behind. There is no packet capture, no elevated privileges, and no network dependency — the analysis is a pure function of its input, which makes results reproducible and easy to run in a lab, on a captured artifact, or inside CI.

## Features

- **Four detection heuristics:**
  - `ip_conflict` — one IP mapped to two or more different MACs within a snapshot (the classic cache-poisoning signature). Severity: critical.
  - `mac_flood` — a single MAC claiming an unusually large number of IPs, suggesting gratuitous-ARP flooding or a host acting as a MITM gateway. Configurable threshold (default 5). Severity: high.
  - `gateway_mac_change` — the designated gateway's MAC changing across a sequence of snapshots, a strong indicator that an attacker has inserted themselves between hosts and the router. Severity: critical.
  - `suspicious_oui` — MACs with the locally-administered bit set, commonly used by randomized or spoofed interfaces. Offline heuristic, no vendor lookups. Severity: low.
- **Dual input formats with auto-detection:** `arp -a` style text (macOS/BSD and Linux variants) and CSV with an `ip,mac,interface,timestamp` header. Blank lines, `#` comments, and `<incomplete>` entries are skipped.
- **MAC-notation normalization:** colon (`aa:bb:cc:dd:ee:ff`), dash (`aa-bb-cc-dd-ee-ff`), and Cisco dotted (`aabb.ccdd.eeff`) forms are all normalized to lowercase colon-separated form so the same host is never counted twice.
- **Text or JSON output:** human-readable summaries for the terminal, structured JSON for pipelines and SIEM ingestion.
- **Scriptable exit-code contract:** `0` clean, `1` findings present, `2` usage/input error — designed to gate CI jobs and automation.

## Architecture

The package is a small, single-responsibility pipeline:

- `arpguard/models.py` — core dataclasses (`ArpEntry`, `Snapshot`, `Finding`, `Severity`) and their ordering/serialization helpers.
- `arpguard/parser.py` — format auto-detection, `arp -a`/CSV parsing, MAC normalization, and the locally-administered / multicast bit checks.
- `arpguard/detectors.py` — the four pure detection functions plus `run_all`, which aggregates and deterministically sorts findings.
- `arpguard/engine.py` — `Analyzer` / `AnalyzerConfig`, which load snapshots from disk and orchestrate the detectors.
- `arpguard/cli.py` — the `arpguard` command, argument parsing, text/JSON rendering, and the exit-code contract.

Detectors never mutate their inputs, which keeps them trivial to unit-test and keeps output deterministic.

## Installation

ARPGuard targets Python 3.9+ and has zero runtime dependencies (standard library only).

```bash
pip install -e .
```

This exposes the `arpguard` console script. The tool can also be invoked as a module:

```bash
python -m arpguard scan ...
```

## Usage

```
arpguard scan <files...> [--gateway IP] [--flood-threshold N] [--format text|json] [--no-oui]
```

Copy-pasteable examples against the bundled `sample_data/` files:

```bash
# A clean snapshot — no indicators, exits 0.
arpguard scan sample_data/clean_snapshot.txt

# Detect an IP bound to two MACs (cache poisoning).
arpguard scan sample_data/poisoned_snapshot.txt

# Detect a single MAC flooding many IPs (CSV input, lower threshold).
arpguard scan sample_data/flood_snapshot.csv --flood-threshold 5

# Detect the gateway's MAC drifting across two snapshots in time order.
arpguard scan sample_data/gateway_t1.txt sample_data/gateway_t2.txt --gateway 192.168.1.1

# Machine-readable output for pipelines; disable the OUI heuristic.
arpguard scan sample_data/poisoned_snapshot.txt --format json --no-oui
```

Sample text output for the poisoned snapshot:

```
Found 1 finding(s):

[CRITICAL] ip_conflict: IP 192.168.1.20 maps to 2 different MACs (a4:83:e7:aa:bb:cc, de:ad:be:ef:00:01) — possible ARP cache poisoning.
    snapshot: poisoned_snapshot.txt
```

The same run with `--format json` emits a structured document (`tool`, `version`, `finding_count`, and a sorted `findings` array), suitable for jq filtering or forwarding to a SIEM.

## Running the tests

```bash
pip install pytest
python -m pytest -q
```

The suite has **78 passing tests at roughly 94% coverage**, spanning the parser, detectors, engine, and CLI. A GitHub Actions workflow (`.github/workflows/ci.yml`) runs the same suite on a **Python 3.9 / 3.11 / 3.12 matrix** on every push and pull request to `main`.

## Ethical & legal note

ARPGuard is a defensive analysis tool. Only analyze networks and ARP data that you own or are explicitly authorized to assess. Collecting ARP tables from, or investigating, networks you do not control may be unlawful in your jurisdiction. Use it for your own lab, your own infrastructure, or engagements where you have written permission.

## Resume Bullet

Built ARPGuard, an offline Python ARP-spoofing/MITM detector (stdlib-only, Python 3.9+) implementing four detection heuristics (IP-MAC conflict, MAC flooding, gateway-MAC drift, locally-administered OUI) over `arp -a`/CSV snapshots; shipped a 78-test pytest suite at ~94% coverage with a 3-version GitHub Actions CI matrix and a scriptable exit-code contract.
