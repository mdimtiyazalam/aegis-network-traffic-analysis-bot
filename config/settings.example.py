# ============================================================
# Network Traffic Analysis Bot
# Centralized Project Configuration
# ============================================================

from pathlib import Path


# 1. Packet Capture Configuration

# Set this to your authorised lab interface before using live capture.
CAPTURE_INTERFACE = "CHANGE_ME"
# Bounded mode only. End after 512 accepted packets or the existing 30-second timeout.
CAPTURE_PACKET_COUNT = 512
CAPTURE_TIMEOUT = 30

# Keep batch statistics without logging every packet in the journal.
DISPLAY_PACKET_DETAILS = False


# 2. Dumpcap Configuration

DUMPCAP_PATH = "/usr/bin/dumpcap"

CAPTURE_PROMISCUOUS_MODE = False

CAPTURE_LEVEL_SSH_EXCLUSION = True

DUMPCAP_SHUTDOWN_TIMEOUT = 5


# 3. Example addresses used by the synthetic labs and regression tests

MANAGEMENT_HOST_IP = "192.168.195.1"
MONITORING_SERVER_IP = "192.168.195.130"
TESTING_HOST_IP = "192.168.195.20"

LAB_NETWORK = "192.168.195.0/24"


# 4. Management Traffic Configuration

MANAGEMENT_SSH_PORT = 22
EXCLUDE_MANAGEMENT_SSH = True


# 5. Honeypot Configuration

HONEYPOT_PORT = 2222


# 6. Database Configuration

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATABASE_DIRECTORY = PROJECT_ROOT / "database"

DATABASE_PATH = DATABASE_DIRECTORY / "network_traffic.db"

SCHEMA_PATH = DATABASE_DIRECTORY / "schema.sql"

DATABASE_TIMEOUT = 5

ENABLE_DATABASE_STORAGE = True


# 7. Network Flow Analysis Configuration

FLOW_SUPPORTED_PROTOCOLS = (
    "TCP",
    "UDP",
    "ICMP",
    "IPv4",
    "IPv6"
)

FLOW_IDLE_TIMEOUTS = {
    "TCP": 120,
    "UDP": 30,
    "ICMP": 10,
    "IPv4": 30,
    "IPv6": 30
}

FLOW_ACTIVE_TIMEOUT = 300

FLOW_DEFAULT_WINDOW_SECONDS = 300

FLOW_MAX_WINDOW_SECONDS = 86400

FLOW_DEFAULT_RESULT_LIMIT = 100

FLOW_MAX_RESULT_LIMIT = 1000


# 8. Network Flow Ranking Configuration

FLOW_DEFAULT_RANKING_LIMIT = 10

FLOW_MAX_RANKING_LIMIT = 100

FLOW_RANKING_FIELDS = (
    "packet_count",
    "total_bytes",
    "duration_seconds",
    "packets_per_second",
    "bytes_per_second",
    "bits_per_second",
    "average_packet_size"
)

FLOW_RATE_RANKING_FIELDS = (
    "packets_per_second",
    "bytes_per_second",
    "bits_per_second"
)
