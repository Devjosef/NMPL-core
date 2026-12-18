# NMPL Core (Network Monitor & Path Locator)

[![License: MIT / Apache-2.0](https://img.shields.io/badge/License-MIT%2FApache--2.0-blue.svg)](#license)

**NMPL Core** is the free, open-source CLI and Python library engine for on-demand packet loss and path diagnostics. It provides adaptive loss detection and downstream persistence analysis to separate real transport loss from control-plane rate-limiting noise, while the self-hosted Pro build adds a continuous background daemon, web dashboard, alert dispatchers, and automated evidence exports.

<img src="demo.gif" width="650" alt="NMPL Terminal Demo" />

For the self-hosted Pro build featuring a web dashboard, background monitoring, alert dispatchers, automated evidence exports, and pre-built Docker containers, visit [getnmpl.com](https://getnmpl.com).

---

## Key Features

- **Adaptive Baseline Detection:** Learns a target's normal baseline over its first ~30 probes and combines dual-size ICMP (`64`/`512` byte) and UDP port-53 checks to reduce false alarms on rate-limited or filtered links.
- **Earliest Segment Identification:** Supports on-demand `mtr` path analysis (`--mtr`) and evaluates downstream persistence to distinguish genuine transport loss from intermediate rate limiting or isolated latency spikes.
- **Library Primitives Included:** Ships `core/enrichment.py` (Team Cymru DNS via optional `dnspython` with RDAP fallback), `core/storage.py` (SQLite WAL `StorageManager`), and `core/verdicts.py` (`classify_verdict()`) for custom scripts and Pro integrations.
- **Offline-Capable CLI Runs:** Core CLI probes, baseline detection, and local JSON/CSV exports run without requiring third-party APIs.

---

## Requirements & Platform Support

- **Python:** 3.9+
- **ICMP/UDP Probes:** Supported on Linux, macOS, and Windows.
- **Hop Tracing (`mtr`):** Requires the `mtr` system binary installed (`sudo apt install mtr` on Linux / `brew install mtr` on macOS).

---

## Quickstart

### Installation

```bash
git clone [https://github.com/Devjosef/NMPL-core.git](https://github.com/Devjosef/NMPL-core.git)
cd NMPL-core
```
### Usage
Run loss checks, live monitoring, or `mtr` path analysis directly via Python:

```bash
# Basic loss test (~30 probes)
python3 -m core 8.8.8.8

# Live single-target monitoring
python3 -m core 8.8.8.8 --watch

# Traceroute + bottleneck analysis
python3 -m core 8.8.8.8 --mtr

# Paris traceroute (--mtr + fixed UDP flow: --udp --port 33434 --localport 43434)
python3 -m core 8.8.8.8 --mtr --paris

# Export MTR hops and analysis to JSON/CSV
python3 -m core 8.8.8.8 --mtr --json=proof.json --csv=hops.csv
```
### Multi-Host / Homelab Usage (No Fleet Daemon Required)
For homelabbers comparing multiple rigs or ISPs, keep Core single-host and compose it with standard tooling:

- **Snapshot & ship:** Run `python3 -m core 1.1.1.1 --mtr --json=host-a.json --csv=host-a.csv` via cron/systemd and copy artifacts to a shared folder or object store.
- **Diff by timestamp:** Compare hop loss and latency across nodes offline to separate a single-rig or LAN issue from an upstream ISP/ECMP event.
- **Need centralized aggregation?** That is where Pro's continuous daemon, database-backed incident lifecycle, dashboard, and alert dispatchers fit.

## Architecture & Detection Engine

Each monitored target receives a dedicated `Detector` instance (`core/detect.py`) that builds a baseline over a warm-up window of ~30 probes. When `--mtr` is used, `run_mtr()` (`core/mtr.py`) executes `mtr -r -c <count> -w --no-dns` and passes the hop list to `analyze_path()` (`core/analyzer.py`) to verify downstream persistence before flagging persistent loss.

## Core Capabilities & Pro Boundary

- **Paris MTR (`--paris`):** Passes `paris=True` to `run_mtr()`, adding `--udp --port 33434 --localport 43434` for a fixed UDP flow during ECMP path diagnostics (requires `--mtr`).
- **CLI & Exports (Core):** Supports single-run checks, `--watch` monitoring, `--interval`, `--mtr` path analysis, and `--json` / `--csv` exports.
- **Unwired Core Modules:** `enrichment.py`, `storage.py`, and `verdicts.py` live in `core/`, but are not invoked automatically by `python3 -m core`.
- **Pro Features (getnmpl.com):** Continuous background monitoring, web dashboard, alert dispatchers, and automated incident evidence exports.

## Limitations

- `mtr` is required for hop-level tracing (`--mtr` and `--paris`).
- `--paris` is evaluated inside `--mtr` mode using a fixed UDP flow (`--udp --port 33434 --localport 43434`).
- Intermediate-hop loss is not always forwarding loss; NMPL evaluates downstream persistence.
- `core/enrichment.py`, `core/storage.py`, and `core/verdicts.py` are library modules rather than automatic CLI workflows in Core.
- Core does not include the Pro background daemon, web dashboard, alert dispatchers, or automated exports.

## License

Dual-licensed under either:

MIT License (LICENSE-MIT or http://opensource.org/licenses/MIT)

Apache License, Version 2.0 (LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0)

At your option.