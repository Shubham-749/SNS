# Multi-Source Intrusion Detection System (IDS)

**Course:** CS8.403 — System and Network Security  
**Assignment:** Lab Assignment 4  
**Language:** Python 3.8+  

---

## Table of Contents

1. [Objective](#1-objective)
2. [System Architecture](#2-system-architecture)
3. [Core Security Requirement](#3-core-security-requirement)
4. [Implementation Details](#4-implementation-details)
5. [How to Generate Network Traffic and Run Experiments](#5-how-to-generate-network-traffic-and-run-experiments)
6. [Threat Model](#6-threat-model)
7. [Detection Model](#7-detection-model)
8. [Attack Scenarios](#8-attack-scenarios)
9. [Metrics](#9-metrics)
10. [Setup and Execution](#10-setup-and-execution)
11. [File Structure](#11-file-structure)

---

## 1. Objective

This system is a lightweight Intrusion Detection System (IDS) that correlates information from
**multiple independent sources** (network sensor + host sensor) to detect attacks. It demonstrates:

- Correlating multiple weak signals into stronger evidence
- Robust behavior in the presence of noise and missing inputs
- A structured alert scoring mechanism to control false positives
- Reproducible experimental evaluation

No full IDS frameworks (Snort/Suricata) are used. The entire system is implemented in Python.

---

## 2. System Architecture

The IDS is organized into modular components, each running as a separate thread on a single machine.
All components communicate through a **unified JSON-based event format** via thread-safe queues.

```
┌─────────────────┐     ┌───────────────┐
│ Attack Simulator │────▶│Network Sensor │──┐
│ (traffic gen)    │     │(socket-based) │  │    ┌───────────────────┐    ┌──────────────┐
└─────────────────┘     └───────────────┘  ├───▶│Correlation Engine │───▶│Alert Manager │──▶ Alerts
                                           │    │ + Anomaly Detect. │    │(Dedup+Score) │
┌─────────────────┐     ┌───────────────┐  │    └───────────────────┘    └──────────────┘
│ Attack Simulator │────▶│ Host Sensor   │──┘
│ (log gen)        │     │(synthetic log)│           │
└─────────────────┘     └───────────────┘    ┌──────┴──────┐
                                             │   Metrics   │
                                             │ (P/R/F1/CPU)│
                                             └─────────────┘
```

### Components

| Component | File | Responsibility |
|---|---|---|
| **Network Sensor** | `network_sensor.py` | Listens on a TCP socket on `127.0.0.1:9900`. Captures connection attempts, extracts flow-level metadata (src/dst IP, ports, protocol, packet count, timestamps). |
| **Host Sensor** | `host_sensor.py` | Monitors synthetic system-level events: failed/successful logins, process executions, file accesses. |
| **Correlation Engine** | `correlation_engine.py` | Sliding-window correlation across sources. Implements 7 rule-based detectors + 1 statistical anomaly detector. |
| **Anomaly Detector** | `anomaly_detector.py` | Z-score based statistical deviation detection with rolling per-IP feature tracking. |
| **Alert Manager** | `alert_manager.py` | Severity scoring (Info→Critical), deduplication with cooldown, single-source severity cap enforcement. |
| **Attack Simulator** | `attack_simulator.py` | Generates benign and malicious traffic using socket-based connections and synthetic host logs. |
| **Metrics** | `metrics.py` | Computes Precision, Recall, F1, FP rate, FN rate, alert latency, CPU/memory usage. |
| **Config** | `config.py` | All tunable parameters centralized in one file. |
| **Event Schema** | `event_schema.py` | Unified JSON event/alert format with strict validation. |

---

## 3. Core Security Requirement

A **Critical** alert is raised **only** when:

- Evidence from **at least two independent sources** (network + host) agrees within a time window, **OR**
- A strong multi-step attack pattern is detected through deterministic rules

**If only one sensor generates evidence, the alert severity CANNOT exceed High**, even if the signal appears suspicious. This is enforced at two levels:

1. In `event_schema.py` → `create_alert()` checks `source_count < 2` and caps severity
2. In `alert_manager.py` → `_process_alert()` double-checks the constraint

---

## 4. Implementation Details

### Unified JSON Event Schema

All modules use a single event format defined in `event_schema.py`. Validation is enforced at every module boundary via `validate_event()`.

```json
{
  "event_id": "550e8400-e29b-41d4-a716-446655440000",
  "timestamp": "2026-04-01T12:00:00+00:00",
  "source": "network",
  "event_type": "connection",
  "severity_hint": "Info",
  "details": {
    "src_ip": "10.0.0.100",
    "dst_ip": "127.0.0.1",
    "dst_port": 22,
    "protocol": "TCP",
    "bytes_received": 150,
    "packet_count": 1,
    "data_preview": "SSH-2.0-OpenSSH_8.9"
  }
}
```

### Sliding Time-Window Correlation

Multiple overlapping windows detect attacks at different speeds:

| Window | Duration | Used By |
|---|---|---|
| Fast scan | 30s | Port scan (rapid probing) |
| General correlation | 60s | Brute-force, replay, noise |
| Login-after-scan | 120s | Cross-source correlation |
| Slow scan | 300s | Stealthy port scanning |

### Rule-Based Detectors (7 rules)

| # | Rule Name | Trigger Condition | Sources |
|---|---|---|---|
| 1 | `brute_force_login` | ≥5 failed logins from same IP in 60s | Host (+Network) |
| 2 | `port_scan_fast` | ≥10 distinct ports accessed in 30s | Network |
| 3 | `port_scan_slow` | ≥15 distinct ports accessed in 300s | Network |
| 4 | `login_after_scan` | Successful login within 120s of port scan | Network+Host |
| 5 | `privilege_escalation` | Privileged process exec after ≥2 failed logins | Host (+Network) |
| 6 | `replay_attack` | ≥3 identical flow signatures in 60s | Network |
| 7 | `noise_injection` | ≥50 events/min, >70% low-information | Network+Host |

### Anomaly Detection (Statistical)

Z-score based detection on per-IP features:

```
z = (f - μ) / (σ + ε)
```

Features tracked: failed login rate, port access rate, connection rate, overall event rate.
An anomaly is flagged when |z| > 2.5 (configurable) with ≥10 historical samples.

### Severity Scoring

```
score(u, t) = Σ w(e)    (weighted sum of evidence in window)
```

| Evidence Type | Weight | Severity Thresholds |
|---|---|---|
| Failed login | 2.0 | Info: score < 2 |
| Login after failures | 5.0 | Low: score ≥ 2 |
| Fast port scan | 3.0 | Medium: score ≥ 5 |
| Slow port scan | 4.0 | High: score ≥ 8 |
| Privilege escalation | 5.0 | Critical: score ≥ 12 AND ≥2 sources |
| Replay detected | 3.5 | |
| Anomaly (z-score) | 3.0 | |

### Deduplication and Cooldown

- Per `(source_ip, rule_name)` cooldown window: **300 seconds**
- Duplicate alerts within cooldown are suppressed and counted
- Different rules from the same IP are NOT suppressed

---

## 5. How to Generate Network Traffic and Run Experiments

### 5.1 Network Traffic Generation

Network traffic is generated on **localhost (127.0.0.1)** using two methods:

1. **Socket-based connections**: Real TCP connections to the network sensor on port 9900. The attack simulator opens sockets and sends flow records using `socket.connect()`.
2. **Simulated flows**: Pre-formed events injected into the network sensor queue with flow-level metadata (src/dst IP, ports, protocol, packet count, timestamps).

No external datasets or real network environments are required.

### 5.2 Network Flow Extraction

The network sensor operates on **flow-level metadata**, not deep packet inspection. For each flow, the following features are extracted:

- Source/destination IPs
- Source/destination ports
- Protocol type (TCP/UDP)
- Packet count
- Bytes received
- Timestamp
- Partial payload preview (first 100 bytes)

### 5.3 Host Log Generation

**Synthetic host logs** are generated by the attack simulator and injected into the host sensor. Examples:

- Failed login attempts: `{src_ip, username, success: false, method: "ssh"}`
- Successful logins: `{src_ip, username, success: true, method: "ssh"}`
- Process executions: `{src_ip, username, process_name, is_privileged: true/false}`

All host logs follow the same unified JSON event schema as network events.

### 5.4 Running Experiments

**Each experiment follows this structured 5-step workflow:**

```
Step 1: Start all IDS components
        → Network Sensor, Host Sensor, Correlation Engine, Alert Manager

Step 2: Generate benign traffic to establish a baseline
        → Normal web requests, logins, DNS queries, process executions

Step 3: Execute a specific attack scenario
        → One of the 5 attack types from Section 8

Step 4: Observe alerts and system behavior
        → Wait for event processing, print alert summary

Step 5: Record metrics and analyze results
        → Compute Precision, Recall, F1, latency, resource usage
```

**Important:** Each experiment runs one scenario in isolation. Multiple scenarios are NOT mixed in a single experiment.

#### Running a single experiment:

```bash
# Each command runs one isolated experiment following all 5 steps
python3 ids_main.py brute_force
python3 ids_main.py port_scan
python3 ids_main.py noise_injection
python3 ids_main.py replay_attack
python3 ids_main.py sensor_failure
python3 ids_main.py multi_source
python3 ids_main.py benign
```

#### Running all experiments sequentially:

```bash
# Runs all 7 experiments, each isolated with fresh component state
python3 ids_main.py all
```

#### Running the complete test suite:

```bash
# Runs all attack scenarios + constraint verification + metrics
python3 test_scenarios.py
```

---

## 6. Threat Model

The adversary has **limited capabilities** and cannot fully compromise the system.

| Capability | Assumed? |
|---|---|
| Brute-force login attempts | ✅ |
| Port scans (fast and slow) | ✅ |
| Replay captured traffic with slight modifications | ✅ |
| Inject noise to hide malicious activity | ✅ |
| Temporarily disable one sensor | ✅ |
| Fully compromise both sensors simultaneously | ❌ |
| Modify detection rules or alert system | ❌ |

---

## 7. Detection Model

### Rule-Based Scoring

Evidence is aggregated using a weighted scoring model:

```
score(u, t) = Σ w(e)
```

Where `w(e)` is the weight assigned to each evidence type. Severity is determined by the accumulated score and the number of independent sources.

### Statistical Anomaly Detection

Anomalies are detected using z-score deviation on rolling statistics:

```
z = (f - μ) / (σ + ε)
```

Useful features include: failed login frequency, number of accessed ports, and request rates per IP.

---

## 8. Attack Scenarios

### Scenario 1: Brute-Force Login Attempts

- **Attack**: Rapid failed SSH logins (15 attempts) from a single IP, followed by one successful login
- **Network events**: TCP connections to port 22 with SSH banner
- **Host events**: Failed login log entries + successful login at the end
- **Expected alert**: `brute_force_login` (severity: High, multi-source)

```bash
python3 ids_main.py brute_force
```

### Scenario 2: Port Scanning

- **Attack**: Probing 20 random ports via TCP SYN connections (fast mode: ~50 ports/sec)
- **Network events**: Port access events with 0 bytes received per port
- **Host events**: None (network-only attack)
- **Expected alert**: `port_scan_fast` (severity: High, single-source → capped)

```bash
python3 ids_main.py port_scan
```

### Scenario 3: Noise Injection

- **Attack**: 100 random low-information connections (zero payload, random ports)
- **Network events**: High-volume connections with empty data
- **Host events**: ~20 random process executions
- **Expected alert**: `noise_injection` and/or `port_scan_fast/slow`

```bash
python3 ids_main.py noise_injection
```

### Scenario 4: Replay Attack

- **Attack**: 5 replays of 3 captured benign flow patterns with timing jitter (10-100ms)
- **Network events**: Repeated identical flow signatures (same port, payload, size)
- **Host events**: None
- **Expected alert**: `replay_attack` (severity: High, single-source)

```bash
python3 ids_main.py replay_attack
```

### Scenario 5: Sensor Failure Simulation

- **Attack**: Network sensor disabled, then brute-force login via host sensor only
- **Network events**: None (sensor is down)
- **Host events**: 8 failed login attempts from attacker IP
- **Expected behavior**: Alerts from host sensor only, severity ≤ High, no Critical
- **Sensor recovery**: Network sensor re-enabled after 2 seconds

```bash
python3 ids_main.py sensor_failure
```

### Scenario 6: Multi-Source Correlated Attack

- **Attack phases**: Port scan → brute-force SSH → successful login → privilege escalation
- **Network events**: Port probes + SSH connections
- **Host events**: Failed logins + successful login + sudo execution
- **Expected alerts**: `port_scan_fast`, `brute_force_login`, `login_after_scan` (Critical), `privilege_escalation` (Critical)

```bash
python3 ids_main.py multi_source
```

Each scenario is **reproducible** (fixed random seed = 42) and **clearly documented** in `attack_simulator.py`.

---

## 9. Metrics

The system reports the following metrics after each experiment:

| Metric | Description |
|---|---|
| **Precision** | Fraction of raised alerts that are true positives |
| **Recall** | Fraction of actual attacks that are detected |
| **F1-Score** | Harmonic mean of Precision and Recall |
| **False Positive Rate** | Benign events incorrectly flagged |
| **False Negative Rate** | Attacks that were missed |
| **Alert Latency** | Time from event generation to alert (ms) |
| **CPU Usage** | Average CPU percent during experiment |
| **Memory Usage** | Average and peak memory (MB) |

---

## 10. Setup and Execution

### Prerequisites

- Python 3.8 or higher
- No root/admin privileges required

### Install Dependencies

```bash
pip install -r requirements.txt
```

The only external dependency is `psutil` (for CPU/memory metrics).

### Quick Start

```bash
# Run the complete test suite (recommended — tests all scenarios + constraints)
python3 test_scenarios.py

# Run all experiments sequentially
python3 ids_main.py all

# Run a single experiment
python3 ids_main.py brute_force
```

### Expected Output

Each experiment prints:

1. Step-by-step workflow progress (`[Step 1]` through `[Step 5]`)
2. Alert summary table (grouped by severity)
3. Metrics report (Precision, Recall, F1, latency, resource usage)

The test suite additionally prints pass/fail status for each test.

---

## 11. File Structure

```
SNS-4/
├── config.py                  # Global configuration constants
├── event_schema.py            # Unified JSON event/alert schema + validation
├── network_sensor.py          # Network sensor (socket-based on localhost)
├── host_sensor.py             # Host sensor (synthetic log generation)
├── anomaly_detector.py        # Z-score statistical anomaly detection
├── correlation_engine.py      # Sliding-window correlation + 7 detection rules
├── alert_manager.py           # Alert severity scoring + deduplication + cooldown
├── attack_simulator.py        # Attack scenario generator (5 scenarios + benign)
├── ids_main.py                # Main orchestrator (5-step experiment workflow)
├── metrics.py                 # Evaluation metrics (P/R/F1/latency/resources)
├── test_scenarios.py          # Complete test suite (all scenarios + constraints)
├── requirements.txt           # Python dependencies (psutil)
├── README.md                  # This file
├── SECURITY.md                # Security design document
└── SNS - 4.docx               # Assignment specification
```
