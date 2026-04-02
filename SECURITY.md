# Security Design Document

## Overview

This document describes the security design rationale behind the Multi-Source Intrusion Detection System (IDS). The system is designed to detect realistic attack behaviors while minimizing false positives through multi-source correlation.

## Threat Model

### Adversary Capabilities

The adversary is assumed to have **limited capabilities**:

| Capability | Assumed? | Notes |
|---|---|---|
| Perform brute-force login attempts | ✅ | Rapid failed logins targeting common accounts |
| Conduct port scans (fast and slow) | ✅ | Both SYN scan and slow/stealthy scanning |
| Replay captured traffic | ✅ | With slight timing modifications |
| Inject noise events | ✅ | High-volume junk to hide real attacks |
| Temporarily disable one sensor | ✅ | E.g., by overwhelming it or exploiting a vulnerability |
| Fully compromise the IDS | ❌ | Cannot modify detection rules or alert system |
| Man-in-the-middle between components | ❌ | Components run on the same machine |

### Key Assumption
The adversary cannot simultaneously compromise both the network and host sensors. This is the foundation of the multi-source correlation requirement.

## Core Security Principles

### 1. Multi-Source Correlation Requirement

**Problem**: Single-sensor IDS systems are vulnerable to evasion. An attacker who understands the sensor's detection logic can craft traffic that avoids detection.

**Solution**: Require evidence from at least two independent sources before raising a Critical alert.

**Implementation**:
- Every alert tracks `source_count` — the number of independent sensor sources contributing evidence
- The `create_alert()` function in `event_schema.py` enforces: if `source_count < 2`, severity is capped at `High`
- The `AlertManager` double-checks this constraint before processing any alert
- The `CorrelationEngine` tracks which sources contributed events for each IP in the correlation window

**Why this matters**: An attacker can evade a network-only IDS by using encrypted channels. They can evade a host-only IDS by not triggering login events. But evading both simultaneously is significantly harder.

### 2. Evidence Scoring Model

Alerts are not binary — they use a weighted scoring model:

```
score(u, t) = Σ w(e)
```

Where `w(e)` is the weight assigned to each piece of evidence. Weights are defined in `config.py`:

| Evidence Type | Weight |
|---|---|
| Failed login | 2.0 |
| Successful login after failures | 5.0 |
| Fast port scan | 3.0 |
| Slow port scan (stealthier) | 4.0 |
| Privilege escalation | 5.0 |
| Replay detected | 3.5 |
| Anomaly (z-score) | 3.0 |

**Design rationale**: Slow port scans receive higher weight than fast scans because they indicate a more sophisticated adversary. Privilege escalation receives the highest weight because it represents the most dangerous post-exploitation activity.

### 3. Statistical Anomaly Detection

**Problem**: Rule-based detection can only catch known patterns. Novel attacks require a different approach.

**Solution**: Z-score based anomaly detection on per-IP features:

```
z = (f - μ) / (σ + ε)
```

Where:
- `f` = current feature value
- `μ` = rolling mean
- `σ` = rolling standard deviation  
- `ε` = small constant to prevent division by zero

**Features monitored**:
- Failed login rate (per minute)
- Port access rate (per minute)
- Connection rate (per minute)
- Overall event rate

**Why z-scores**: Z-scores are simple, interpretable, and require minimal training data. They establish per-IP baselines, so a normally quiet IP that suddenly generates many connections is flagged, while a known-busy IP is not.

**Minimum sample requirement**: Anomaly detection requires at least 10 historical samples before flagging, preventing false positives during the learning phase.

### 4. Alert Deduplication and Cooldown

**Problem**: A sustained brute-force attack could generate hundreds of identical alerts, overwhelming the operator and hiding real threats.

**Solution**: Per-(source_ip, rule_name) cooldown window (default: 300 seconds).

**Implementation**:
- `AlertManager` maintains a dictionary mapping `(source_ip, rule_name)` → last alert timestamp
- If a new alert arrives within the cooldown window, it is suppressed
- Statistics track the number of deduplicated alerts

**Design rationale**: 300 seconds provides a balance between responsiveness (detecting changed attack patterns) and noise reduction. The key is keyed on both IP and rule, so the same IP triggering a *different* rule gets through immediately.

### 5. Sensor Failure Resilience

**Problem**: An adversary might attempt to disable one sensor before attacking.

**Solution**: 
- Each sensor has an `enabled` flag controlled via a `threading.Event`
- When disabled, the sensor drops events silently (no crash, no exception)
- The remaining sensor continues to operate independently
- The correlation engine adapts: with only one source, it cannot reach Critical severity

**Security guarantee**: Even with one sensor disabled, the system still detects attacks at up to High severity. The attacker gains stealth against Critical alerts but cannot fully evade detection.

### 6. Unified Event Schema

**Problem**: Inconsistent event formats across modules can lead to parsing errors, missed detections, or worse — security bypasses where malformed events slip through.

**Solution**: 
- Single schema definition in `event_schema.py`
- `validate_event()` called at every boundary (sensor output, correlation engine input)
- Strict type and value checking for all fields
- Events that fail validation raise `ValueError` — they are never silently dropped or partially processed

### 7. Sliding Time Window

**Problem**: Attackers may spread their activity over time to avoid detection thresholds based on fixed intervals.

**Solution**: Multiple overlapping sliding windows:
- 30s for fast port scans
- 60s for brute-force and general correlation
- 120s for login-after-scan correlation
- 300s for slow port scans

Events are timestamped and indexed, with old events cleaned up to bound memory usage.

## Attack-Specific Detection Rationale

### Brute-Force Login
- **Detection**: ≥5 failed logins in 60 seconds from the same IP
- **Multi-source enhancement**: When network sensor also sees SSH connections, the alert gains a second source
- **Why threshold 5**: Balances catching real attacks vs. legitimate users mistyping passwords

### Port Scanning
- **Fast scan**: ≥10 ports in 30 seconds — characteristic of tools like nmap with default settings
- **Slow scan**: ≥15 ports in 300 seconds — catches stealthier scans that spread probes over time
- **Why two rules**: Sophisticated attackers know about fast-scan detection and deliberately slow down

### Replay Attacks
- **Detection**: ≥3 identical flow signatures in 60 seconds
- **Flow signature**: hash of (destination port, protocol, payload size, partial content)
- **Design note**: Uses flow-level signatures rather than packet-level, making it robust against minor byte-level variations

### Noise Injection
- **Detection**: ≥50 events/minute with >70% having zero payload
- **Rationale**: Legitimate traffic carries data; noise injection floods with empty connections
- **Why 70%**: Allows for some legitimate connection timeouts without triggering

### Privilege Escalation
- **Detection**: Privileged process execution after ≥2 failed logins
- **Multi-source**: Failed logins (host) + network connections = Critical
- **Post-exploitation focus**: This is the most dangerous scenario because it indicates the attacker has gained access

## Limitations

1. **No deep packet inspection**: Operates on flow-level metadata only
2. **No encrypted traffic analysis**: Cannot inspect TLS/SSL payload
3. **Synthetic environment**: Tested with simulated traffic, not real-world data
4. **Statistical learning**: Anomaly detector requires a baseline period before being effective
5. **Single-machine deployment**: All components run on localhost; not designed for distributed environments

## Future Improvements

- TLS certificate analysis for encrypted traffic correlation
- Machine learning-based anomaly detection (e.g., isolation forest)
- Distributed deployment with message queue (Redis/RabbitMQ)
- Integration with external threat intelligence feeds
- Persistent alert storage (SQLite/PostgreSQL)
