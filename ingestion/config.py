"""Central configuration for ThreatStream SA Stage 2 ingestion."""

from pathlib import Path

# Project paths
PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
DATA_RAW_DIR: Path = PROJECT_ROOT / "data" / "raw"
MANIFEST_PATH: Path = DATA_RAW_DIR / "ingestion_manifest.jsonl"

# CISA Known Exploited Vulnerabilities (KEV) public feed settings
CISA_KEV_SOURCE_NAME: str = "cisa_kev"
CISA_KEV_URL: str = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
CISA_KEV_ALLOWED_HOSTS: frozenset[str] = frozenset({"www.cisa.gov"})

# abuse.ch Feodo Tracker public feed settings (recommended C2 IP blocklist)
FEODO_TRACKER_SOURCE_NAME: str = "feodo_tracker"
FEODO_TRACKER_URL: str = (
    "https://feodotracker.abuse.ch/downloads/"
    "ipblocklist_recommended.json"
)
FEODO_TRACKER_ALLOWED_HOSTS: frozenset[str] = frozenset({"feodotracker.abuse.ch"})

# Network security settings
# Explicit (connect_timeout_seconds, read_timeout_seconds) tuple
HTTP_TIMEOUT: tuple[int, int] = (10, 30)
HTTP_CHUNK_SIZE: int = 64 * 1024  # 64 KiB streaming read chunks
MAX_RESPONSE_BYTES: int = 20 * 1024 * 1024  # 20 MiB upper safety cap
ALLOWED_HTTPS_PORTS: frozenset[int] = frozenset({443})
USER_AGENT: str = "ThreatStreamSA/0.2 (defensive-cti-pipeline)"

# Restrictive POSIX filesystem permissions (owner-only least privilege)
DIR_MODE: int = 0o700
FILE_MODE: int = 0o600
