from typing import List, Optional
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Application
    APP_NAME: str = "NexGuard Cyber Security Suite"
    APP_VERSION: str = "0.1.0"
    DEBUG: bool = False

    # Server
    HOST: str = "0.0.0.0"
    PORT: int = 8000

    # Database
    DATABASE_URL: str = "postgresql+psycopg2://nexguard:nexguard_password@localhost:5432/nexguard_cyber"
    POSTGRES_USER: str = "nexguard"
    POSTGRES_PASSWORD: str = "nexguard_password"
    POSTGRES_DB: str = "nexguard_cyber"

    # Security
    SECRET_KEY: str = "your-super-secret-key-change-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # CORS (comma-separated in environment files)
    BACKEND_CORS_ORIGINS: str = "http://localhost:5173,http://localhost:3000"

    @property
    def cors_origins(self) -> List[str]:
        return [
            origin.strip()
            for origin in self.BACKEND_CORS_ORIGINS.split(",")
            if origin.strip()
        ]

    # Audit logging
    AUDIT_LOG_ENABLED: bool = True

    # Rate limiting (per API process; use a shared store for multiple replicas)
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_REQUESTS: int = 120
    RATE_LIMIT_WINDOW_SECONDS: int = 60
    AUTH_RATE_LIMIT_REQUESTS: int = 10

    # Scan worker
    SCAN_TIMEOUT_SECONDS: int = 600
    SCAN_STALE_MINUTES: int = 30

    # OpenVAS / Greenbone Management Protocol (GMP)
    # Default transport is the local gvmd unix socket shared by Compose.
    # Set OPENVAS_GMP_HOST to use TLS instead (port 9390 by default).
    OPENVAS_GMP_SOCKET: str = "/run/gvmd/gvmd.sock"
    OPENVAS_GMP_HOST: str = ""
    OPENVAS_GMP_PORT: int = 9390
    OPENVAS_USERNAME: str = "admin"
    OPENVAS_PASSWORD: str = "admin"
    OPENVAS_SCAN_CONFIG_ID: str = "daba56c8-73ec-11df-a475-002264764cea"  # Full and fast
    OPENVAS_SCANNER_ID: str = "08b69003-5fc2-4037-a479-93b440211c73"  # OpenVAS Default
    OPENVAS_PORT_LIST_ID: str = "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"  # All IANA assigned TCP
    OPENVAS_TIMEOUT_SECONDS: int = 3600
    OPENVAS_POLL_INTERVAL_SECONDS: int = 15
    OPENVAS_KEEP_REMOTE_OBJECTS: bool = True

    # NIPE (NexGuard Intelligent Pentesting Engine / AgntX-Hunter Bridge)
    NIPE_WORKSPACES_DIR: str = "/var/nexguard/nipe_runs"
    AGNTX_HUNTER_DIR: str = "/opt/agntx-hunter"
    NIPE_STALE_MINUTES: int = 60
    NIPE_TIMEOUT_SECONDS: int = 3600
    NIPE_DEFAULT_RPS: float = 1.0
    NIPE_MAX_PARALLEL: int = 2

    # Local-First CVE / CVSS / EPSS / CISA KEV Enrichment
    NVD_API_KEY: Optional[str] = None
    NVD_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    EPSS_API_URL: str = "https://api.first.org/data/v1/epss"
    CISA_KEV_URL: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    CVE_CACHE_TTL_HOURS: int = 168
    CVE_OFFLINE_MODE: bool = False
    CVE_HTTP_TIMEOUT_SECONDS: int = 15

    # Logging
    LOG_LEVEL: str = "INFO"

    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()