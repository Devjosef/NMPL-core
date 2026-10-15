# NMPL Core (No More Packet Loss)

[![License: MIT / Apache-2.0](https://img.shields.io/badge/License-MIT%2FApache--2.0-blue.svg)](#license)

**NMPL Core** is the free, open-source CLI engine for manual diagnostics and scripting. It provides adaptive loss detection and downstream persistence analysis to separate real transport loss from ICMP noise, while the Pro build adds a continuous background daemon, web dashboard, ASN/RDAP enrichment, and evidence exports.

<img src="https://raw.githubusercontent.com/Devjosef/NMPL-core/main/demo.gif" width="650" alt="NMPL Terminal Demo" />

For the production-ready build featuring a web dashboard, ASN/RDAP network enrichment lookups, automated evidence exports, background monitoring, and pre-built Docker containers, visit [getnmpl.com](https://getnmpl.com).

It provides real-time packet loss detection, per-target adaptive baseline analysis, and automated path analysis to identify the earliest credible affected segment.

---

## Key Features

- **Adaptive Baseline Detection:** Learns a target's normal baseline over its first ~30 probes to reduce false alarms on naturally lossy or rate-limited links.
- **Earliest Segment Identification:** Runs `mtr` on detected loss events and evaluates downstream persistence to distinguish genuine transport loss from intermediate ICMP rate limiting (CoPP).
- **Offline-capable:** Core detection, latency tracking, and metric persistence run without third-party APIs.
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

### Installation

```bash
git clone https://github.com/Devjosef/NMPL-core.git
cd NMPL-core
```

## Usage

Run a 30-probe diagnostic, live monitoring, or MTR analysis directly using Python:

```bash
# Basic loss test
python3 -m core 8.8.8.8

# Live single-target monitoring
python3 -m core 8.8.8.8 --watch

# Traceroute + bottleneck analysis
python3 -m core 8.8.8.8 --mtr

# Paris traceroute with a stable UDP flow
python3 -m core 8.8.8.8 --paris

# Live monitoring with asynchronous webhook alerts
python3 -m core 8.8.8.8 --watch --webhook-url https://example.com/nmpl-alerts

# Export raw hop data to JSON/CSV
python3 -m core 8.8.8.8 --mtr --json=proof.json --csv=hops.csv
```

Paris tracing uses raw IPv4 ICMP responses and may require elevated privileges.

## Architecture & Detection Engine

Each monitored target receives a dedicated, persistent Detector instance. It establishes an initial baseline over a warm-up window of ~30 probes to account for targets that naturally throttle ICMP traffic. Intermediate hop loss is verified against downstream hops to ensure isolated router rate-limiting is filtered out before triggering alerts.

## Core Integrations & Pro Features

- **Paris Traceroute (Core):** Fixed UDP flow identifiers stabilize path mapping across TTL probes and ECMP routes.

- **Webhook Alerting (Core):** Monitoring alerts are sent as JSON asynchronously, with bounded retries.

- **Pro Features (getnmpl.com):** Web dashboard, historical database baselining, ASN/RDAP enrichment, background daemon monitoring, and automated incident evidence exports.

## Limitations

- `mtr` is required for hop-level tracing.
- Intermediate-hop loss is not always forwarding loss; NMPL evaluates downstream persistence.
- Core does not include the Pro dashboard, ASN/RDAP enrichment, incident archive, or automated exports.

## License

Dual-licensed under either:

MIT License (LICENSE-MIT or http://opensource.org/licenses/MIT)

Apache License, Version 2.0 (LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0)

At your option.
