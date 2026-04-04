# Security Design Document

## Overview

This document describes the security design rationale behind the Multi-Source Intrusion Detection
System (IDS). The system detects realistic attack behaviors while minimizing false positives through
multi-source correlation. All components run as threads on a single machine and communicate via
thread-safe queues using a unified JSON event schema.

---

## 1. Threat Model

### Adversary Capabilities

The adversary is assumed to have limited capabilities:

| Capability                                        | Assumed? | Notes                                               |
|---------------------------------------------------|----------|-----------------------------------------------------|
| Brute-force login attempts                        | Yes      | Rapid failed logins targeting common accounts       |
| Port scans (fast and slow)                        | Yes      | Both SYN scan and slow/stealthy scanning            |
| Replay captured traffic with modifications        | Yes      | With slight timing jitter                           |
| Inject noise events to mask real activity         | Yes      | High-volume zero-payload connections                |
| Temporarily disable one sensor                    | Yes      | e.g., by overwhelming or exploiting a vulnerability |
| Fully compromise the IDS detection engine         | No       | Cannot modify detection rules or alert system       |
| Man-in-the-middle between IDS components          | No       | All components run on the same machine              |
| Simultaneously compromise both sensors            | No       | Core assumption enabling multi-source correlation   |

### Key Assumption

The adversary cannot simultaneously compromise both the network and host sensors. This is the
foundation of the multi-source correlation requirement: an attacker who evades one sensor will
still be caught by the other.

---

## 2. Core Security Principles

### 2.1 Multi-Source Correlation Requirement

**Problem:** Single-sensor IDS systems are vulnerable to evasion. An attacker who understands
a sensor's detection logic can craft traffic that avoids triggering it.

**Solution:** Require evidence from at least two independent sources before raising a Critical
alert. Every alert carries a source_count field tracking how many distinct sensor sources
contributed evidence for that IP within the correlation window.

**Enforcement is implemented at two independent layers:**

- Layer 1 (event_schema.py): The create_alert() function checks source_count < 2 and
  automatically downgrades severity from Critical to High before the alert is emitted.
- Layer 2 (alert_manager.py): The _process_alert() method re-checks the same constraint
  as a safety net before the alert is logged or forwarded to callbacks.

**Why this matters:** An attacker can evade a network-only IDS by using encrypted channels.
They can evade a host-only IDS by avoiding login events. Evading both simultaneously requires
a significantly more capable adversary, exceeding the assumed threat model.

### 2.2 Evidence Scoring Model

Alerts use a weighted scoring model rather than binary thresholds:

    score(u, t) = sum of w(e) for all evidence e in the time window

Weights are defined in config.py:

| Evidence Type                        | Weight |
|--------------------------------------|--------|
| Failed login                         | 2.0    |
| Successful login after failures      | 5.0    |
| Fast port scan (per port)            | 3.0    |
| Slow port scan (per port)            | 4.0    |
| Privilege escalation                 | 5.0    |
| Replay detected                      | 3.5    |
| Statistical anomaly (z-score based)  | 3.0    |
| Normal login                         | 0.1    |
| Process execution                    | 0.3    |
| Connection attempt                   | 0.5    |

**Design rationale:** Slow port scans receive higher weight than fast scans because they indicate
a more deliberate, sophisticated adversary. Privilege escalation and successful login after
failures receive the highest weights because they represent the most dangerous post-exploitation
activities. Low-weight entries (normal login, process exec, connection) allow benign activity to
accumulate baseline context without generating spurious alerts.

Severity thresholds based on score:

    Info:     score < 2
    Low:      score >= 2
    Medium:   score >= 5
    High:     score >= 8
    Critical: score >= 12 AND source_count >= 2

### 2.3 Statistical Anomaly Detection

**Problem:** Rule-based detection only catches known patterns. Novel or mutated attacks require
a complementary approach.

**Solution:** Z-score based anomaly detection on per-IP rolling feature statistics:

    z = (f - mean) / (std + epsilon)

Where:
- f       = current feature value
- mean    = rolling mean over the last ANOMALY_ROLLING_WINDOW (100) samples
- std     = rolling standard deviation
- epsilon = 1e-6 (prevents division by zero)

**Features monitored per IP:**
- failed_login_rate: failed login events per minute
- port_access_rate: distinct port accesses per minute
- connection_rate: connection events per minute
- event_rate: all event types combined per minute

**Flagging condition:** |z| > 2.5 (configurable via ANOMALY_Z_THRESHOLD in config.py)

**Minimum sample requirement:** At least 10 historical data points (ANOMALY_MIN_SAMPLES) must
exist before anomaly flagging begins. This prevents false positives during the learning phase
when variance estimates are unreliable.

**Why z-scores:** Z-scores are simple, interpretable, and require no pre-labelled training data.
They establish per-IP baselines so a normally quiet IP generating a sudden spike is flagged,
while a known high-traffic IP is not. This makes detection adaptive to the actual traffic profile
of each observed address.

### 2.4 Alert Deduplication and Cooldown

**Problem:** A sustained attack could generate hundreds of identical alerts, overwhelming
the operator and obscuring other real threats.

**Solution:** A per-(source_ip, rule_name) cooldown window of 300 seconds (ALERT_COOLDOWN).

**Implementation in alert_manager.py:**
- A dictionary maps (source_ip, rule_name) to the timestamp of the last emitted alert.
- On receiving a new alert, the elapsed time since the last alert for that key is computed.
- If elapsed < ALERT_COOLDOWN, the alert is suppressed and the deduplicated counter is incremented.
- If elapsed >= ALERT_COOLDOWN, the alert is processed normally and the timestamp is updated.

**Key design point:** The cooldown key includes both the IP and the rule name. This means the
same IP triggering a different rule (e.g., port_scan_fast followed by brute_force_login) always
passes through immediately. Only exact (IP, rule) repeats within the window are suppressed.

### 2.5 Sensor Failure Resilience

**Problem:** An adversary might disable one sensor before conducting an attack to evade detection.

**Solution:** Each sensor exposes an enabled threading.Event flag.

- When disabled, the sensor silently drops all incoming events without crashing or raising
  exceptions. The rest of the system continues operating normally.
- The correlation engine tracks source_count dynamically. With only one active source,
  source_count < 2 is enforced, capping all alerts at High regardless of score.
- Sensor recovery is clean: calling enable() on the sensor immediately resumes normal event
  processing without requiring a restart.

**Security guarantee:** Even with one sensor disabled, the IDS continues detecting attacks at
up to High severity. The attacker gains partial stealth against Critical-level alerts but
cannot fully suppress detection. This is an intentional and documented trade-off.

### 2.6 Unified Event Schema and Strict Validation

**Problem:** Inconsistent event formats across modules can cause parsing errors, missed
detections, or security bypasses where malformed events slip through unprocessed.

**Solution:** A single schema is defined once in event_schema.py and enforced at every
module boundary via validate_event().

Validation checks performed on every event:
- Presence of all required fields: event_id, timestamp, source, event_type, details
- source must be one of: network, host
- event_type must be one of the defined valid types (connection, login_attempt,
  login_success, process_exec, port_access, dns_query, file_access, privilege_escalation)
- severity_hint must be one of the five valid severity levels if present
- details must be a dictionary
- timestamp must be a valid ISO-8601 string

Events that fail validation raise a ValueError immediately. They are never silently dropped
or partially processed.

### 2.7 Sliding Time Windows

**Problem:** Attackers may spread activity over time to stay below fixed-interval detection
thresholds.

**Solution:** Multiple overlapping sliding windows, each targeting a different attack tempo:

| Window Name        | Duration | Rules Using It                          |
|--------------------|----------|-----------------------------------------|
| Fast scan window   | 30s      | port_scan_fast                          |
| Correlation window | 60s      | brute_force_login, replay_attack, noise_injection |
| Login-after-scan   | 120s     | login_after_scan, privilege_escalation  |
| Slow scan window   | 300s     | port_scan_slow                          |

The sliding window implementation in the correlation engine:
- Events are appended to a per-IP list as they arrive.
- On each new event, a cleanup pass removes entries older than SLOW_SCAN_WINDOW (300s),
  bounding memory usage.
- Each rule independently filters its own relevant window from the stored events.

---

## 3. Attack-Specific Detection Rationale

### Brute-Force Login (brute_force_login)

- Trigger: >= 5 failed logins from the same IP within 60 seconds.
- Multi-source enhancement: When the network sensor also observes SSH connections (port 22)
  from the same IP, source_count reaches 2, enabling Critical severity if the score exceeds 12.
- Threshold rationale: 5 failures balances catching real attacks against false-positiving on
  legitimate users mistyping their passwords. In the multi_source scenario with 8+ failures
  and SSH network evidence, scores reach Critical territory.
- After firing, the failed login tracker for that IP is cleared to prevent the same batch
  of events from triggering repeated alerts. A new accumulation must occur.

### Port Scanning (port_scan_fast, port_scan_slow)

- Fast scan trigger: >= 10 distinct destination ports accessed within 30 seconds.
- Slow scan trigger: >= 15 distinct destination ports accessed within 300 seconds.
- Both rules count only distinct ports. Repeated connections to the same port do not
  inflate the count.
- Two separate rules exist because sophisticated attackers deliberately slow their probe
  rate to evade fast-scan detection. The slow scan rule catches this pattern while accepting
  a longer detection delay.
- These are network-only detections. Since a single source is involved, severity is capped
  at High regardless of how many ports are probed.

### Replay Attacks (replay_attack)

- Trigger: >= 3 occurrences of an identical flow signature within 60 seconds.
- Flow signature: a string combining dst_port, protocol, bytes_received, and the first 50
  characters of data_preview. This is deliberately coarse to catch replays even when minor
  byte-level variations are introduced (as in the simulator's jitter).
- The replay rule only applies to network connection events from the network source, not
  host events, since host-side replays have a different detection profile.
- After detection, the matched flow history entries are cleared to avoid re-firing on the
  same replay batch.

### Noise Injection (noise_injection)

- Trigger: >= 50 events per minute from one IP AND more than 70% of those events are
  low-information (EVENT_CONNECTION with bytes_received == 0).
- The low-information ratio threshold of 70% is intentional: it tolerates some legitimate
  connection timeouts or probes without firing, while catching sustained zero-payload flooding.
- After detection, the event rate tracker for that IP is reset.

### Login After Port Scan (login_after_scan)

- Trigger: Network evidence of >= 3 distinct ports probed AND host evidence of a successful
  login, both within the 120-second login-after-scan window.
- This is an inherently multi-source rule. It requires both a network event (port access) and
  a host event (successful login) within the same window for the same IP.
- Because source_count is always 2 for this rule, it can reach Critical severity if the
  combined evidence score exceeds 12.

### Privilege Escalation (privilege_escalation)

- Trigger: A privilege escalation event (is_privileged process execution) occurs after >= 2
  failed logins from the same IP within 120 seconds.
- Privilege escalation is the highest-risk post-exploitation activity tracked by the system.
  Its evidence weight (5.0) is equal to successful-login-after-failures.
- Combined with failed login weight contributions (2.0 per failure), even 2 failures plus
  one privilege escalation event yields a score of 9.0, reaching High severity.
  With network corroboration (source_count >= 2), Critical becomes reachable.

### Statistical Anomaly (anomaly_zscore)

- The anomaly detector runs on every ingested event in parallel with the rule-based detectors.
- It is a general-purpose detector that can catch attack patterns not covered by the seven
  named rules, including novel or slow-building anomalies.
- Because a single event's source is always one sensor, anomaly alerts begin with
  source_count = 1 and are capped at High unless the correlation engine subsequently
  combines the anomaly evidence with corroborating events from a second source.

---

## 4. Limitations

- No deep packet inspection: The system operates on flow-level metadata only.
- No encrypted traffic analysis: TLS/SSL payload content cannot be inspected.
- Synthetic environment: Tested with simulated traffic, not real-world packet captures.
- Anomaly detector requires a warm-up period: At least 10 samples per IP must accumulate
  before statistical anomaly detection becomes active for that IP.
- Single-machine deployment: All components share a process on localhost. The system is not
  designed for distributed or multi-host deployment.
- Fixed-seed reproducibility: The attack simulator uses seed=42 by default, making all
  experiments fully reproducible but not representative of adversarial randomness in
  production environments.

---

## 5. Configuration Reference (config.py)

All detection thresholds, time windows, weights, and network settings are centralized in
config.py. Key parameters:

| Parameter                  | Default | Description                                      |
|----------------------------|---------|--------------------------------------------------|
| CORRELATION_WINDOW         | 60s     | General correlation window                       |
| FAST_SCAN_WINDOW           | 30s     | Fast port scan detection window                  |
| SLOW_SCAN_WINDOW           | 300s    | Slow port scan and event retention window        |
| LOGIN_AFTER_SCAN_WINDOW    | 120s    | Cross-source login-after-scan window             |
| ALERT_COOLDOWN             | 300s    | Per-(IP, rule) deduplication cooldown            |
| BRUTE_FORCE_THRESHOLD      | 5       | Min failed logins to trigger brute force rule    |
| FAST_SCAN_PORT_THRESHOLD   | 10      | Min ports for fast scan alert                    |
| SLOW_SCAN_PORT_THRESHOLD   | 15      | Min ports for slow scan alert                    |
| ANOMALY_Z_THRESHOLD        | 2.5     | Z-score threshold for anomaly flagging           |
| NOISE_RATE_THRESHOLD       | 50      | Events/min threshold for noise detection         |
| REPLAY_SIMILARITY_THRESHOLD| 0.85    | Similarity threshold for replay detection        |
| ANOMALY_ROLLING_WINDOW     | 100     | Number of data points for rolling statistics     |
| ANOMALY_MIN_SAMPLES        | 10      | Minimum samples before anomaly detection active  |
| NETWORK_SENSOR_PORT        | 9900    | TCP port the network sensor listens on           |

---

## 6. Future Improvements

- TLS certificate analysis for encrypted traffic correlation
- Machine learning-based anomaly detection (e.g., Isolation Forest, LSTM)
- Distributed deployment with a message queue such as Redis or RabbitMQ
- Integration with external threat intelligence feeds (IP reputation, CVE databases)
- Persistent alert storage in SQLite or PostgreSQL for post-incident forensics
- Per-rule sensitivity tuning via a configuration API without code changes
