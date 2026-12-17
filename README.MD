# NMPL Core (Network Monitor & Path Locator)

[![License: MIT / Apache-2.0](https://img.shields.io/badge/License-MIT%2FApache--2.0-blue.svg)](#license)

**NMPL Core** is the free, open-source CLI engine for manual diagnostics and scripting. It provides adaptive loss detection and downstream persistence analysis to separate real transport loss from control-plane rate-limiting noise, while the Pro build adds a continuous background daemon, web dashboard, ASN/RDAP enrichment, and evidence exports.

<img src="demo.gif" width="650" alt="NMPL Terminal Demo" />

For the self-hosted Pro build featuring a web dashboard, ASN/RDAP network enrichment lookups, automated evidence exports, background monitoring, and pre-built Docker containers, visit [getnmpl.com](https://getnmpl.com).

---

## Key Features

- **Adaptive Baseline Detection:** Learns a target's normal baseline over its first ~30 probes to reduce false alarms on naturally lossy or rate-limited links.
- **Earliest Segment Identification:** Runs `mtr` on detected loss events and evaluates downstream persistence to distinguish genuine transport loss from intermediate rate limiting.
- **Offline-capable:** Core detection, latency tracking, and local exports run without third-party APIs.
- **Zero External UI Dependencies:** Designed to be imported directly as a Python package or run via lightweight CLI scripts.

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
Run loss checks, live monitoring, or mtr path analysis directly via Python:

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

## Architecture & Detection Engine

Each monitored target receives a dedicated `Detector` instance that builds a baseline over a warm-up window of ~30 probes. When `--mtr` is used, `run_mtr()` executes `mtr -r -c <count> -w --no-dns` and passes the hop list to `analyze_path()` to verify downstream persistence before flagging persistent loss.

## Core Capabilities & Pro Features

- **Paris MTR (`--paris`):** Passes `paris=True` to `run_mtr()`, adding `--udp --port 33434 --localport 43434` for a fixed UDP flow during ECMP path diagnostics (requires `--mtr`).
- **CLI & Exports (Core):** Supports single-run checks, `--watch` monitoring, `--mtr` path analysis, and `--json` / `--csv` exports.
- **Pro Features (getnmpl.com):** Web dashboard, historical database baselining, ASN/RDAP enrichment, background daemon monitoring, alert dispatchers, and automated incident evidence exports.

## Limitations

- `mtr` is required for hop-level tracing (`--mtr` and `--paris`).
- `--paris` is evaluated inside `--mtr` mode using a fixed UDP flow (`--udp --port 33434 --localport 43434`).
- Intermediate-hop loss is not always forwarding loss; NMPL evaluates downstream persistence.
- Core does not include the Pro dashboard, ASN/RDAP enrichment, incident archive, or automated exports.

## License

Dual-licensed under either:

MIT License (LICENSE-MIT or http://opensource.org/licenses/MIT)

Apache License, Version 2.0 (LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0)

At your option.