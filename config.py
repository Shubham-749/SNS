"""
Global configuration constants for the Multi-Source IDS.
All tunable parameters are centralized here.
"""

# ─── Time Windows (seconds) ─────────────────────────────────────────────────
CORRELATION_WINDOW = 60        # Default sliding window for correlation
FAST_SCAN_WINDOW = 30          # Window for fast port scan detection
SLOW_SCAN_WINDOW = 300         # Window for slow port scan detection
LOGIN_AFTER_SCAN_WINDOW = 120  # Window for login-after-scan correlation
ALERT_COOLDOWN = 300           # Deduplication cooldown per (ip, rule)

# ─── Detection Thresholds ───────────────────────────────────────────────────
BRUTE_FORCE_THRESHOLD = 5     # Failed logins to trigger brute-force rule
FAST_SCAN_PORT_THRESHOLD = 10  # Distinct ports for fast scan detection
SLOW_SCAN_PORT_THRESHOLD = 15  # Distinct ports for slow scan detection
ANOMALY_Z_THRESHOLD = 2.5     # Z-score threshold for anomaly detection
NOISE_RATE_THRESHOLD = 50     # Events/sec to flag as noise injection
REPLAY_SIMILARITY_THRESHOLD = 0.85  # Similarity score for replay detection

# ─── Severity Levels ────────────────────────────────────────────────────────
SEVERITY_INFO = "Info"
SEVERITY_LOW = "Low"
SEVERITY_MEDIUM = "Medium"
SEVERITY_HIGH = "High"
SEVERITY_CRITICAL = "Critical"

SEVERITY_ORDER = {
    SEVERITY_INFO: 0,
    SEVERITY_LOW: 1,
    SEVERITY_MEDIUM: 2,
    SEVERITY_HIGH: 3,
    SEVERITY_CRITICAL: 4,
}

# ─── Evidence Weights ───────────────────────────────────────────────────────
EVIDENCE_WEIGHTS = {
    "failed_login": 2.0,
    "successful_login_after_failures": 5.0,
    "port_scan_fast": 3.0,
    "port_scan_slow": 4.0,
    "privilege_escalation": 5.0,
    "replay_detected": 3.5,
    "noise_injection": 2.0,
    "anomaly_zscore": 3.0,
    "connection_attempt": 0.5,
    "normal_login": 0.1,
    "process_exec": 0.3,
}

# ─── Score Thresholds for Severity ──────────────────────────────────────────
SCORE_THRESHOLDS = {
    SEVERITY_INFO: 0,
    SEVERITY_LOW: 2,
    SEVERITY_MEDIUM: 5,
    SEVERITY_HIGH: 8,
    SEVERITY_CRITICAL: 12,
}

# ─── Network Configuration ──────────────────────────────────────────────────
IDS_HOST = "127.0.0.1"
NETWORK_SENSOR_PORT = 9900    # Port the network sensor listens on
MONITORED_PORTS = [22, 80, 443, 8080, 3306, 5432, 6379, 27017, 21, 23,
                   25, 53, 110, 143, 993, 995, 8443, 3389, 5900, 11211]

# ─── Anomaly Detector ───────────────────────────────────────────────────────
ANOMALY_ROLLING_WINDOW = 100  # Number of data points for rolling stats
ANOMALY_MIN_SAMPLES = 10     # Minimum samples before flagging anomalies

# ─── Logging ─────────────────────────────────────────────────────────────────
LOG_LEVEL = "INFO"
LOG_FORMAT = "%(asctime)s [%(name)-18s] %(levelname)-8s %(message)s"
LOG_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

# ─── Event Sources ───────────────────────────────────────────────────────────
SOURCE_NETWORK = "network"
SOURCE_HOST = "host"

# ─── Event Types ─────────────────────────────────────────────────────────────
EVENT_CONNECTION = "connection"
EVENT_LOGIN_ATTEMPT = "login_attempt"
EVENT_LOGIN_SUCCESS = "login_success"
EVENT_PROCESS_EXEC = "process_exec"
EVENT_PORT_ACCESS = "port_access"
EVENT_DNS_QUERY = "dns_query"
EVENT_FILE_ACCESS = "file_access"
EVENT_PRIVILEGE_ESCALATION = "privilege_escalation"
