"""
Central configuration for the AD Security Assessment Toolkit.

Data source mode:
  - "mock": uses the in-memory / generated mock AD dataset (default, no lab required)
  - "ldap": placeholder adapter for a real, authorized AD environment (Phase 2 of this project)

Nothing in this application ever writes to a real directory service. The LDAP
adapter, when implemented, must only issue read-only bind + search operations.
"""
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    APP_NAME: str = "AD Security Assessment Toolkit"
    ENVIRONMENT: str = "development"

    # Data source: "mock" or "ldap"
    AD_SOURCE_MODE: str = "mock"

    # --- LDAP adapter settings (only used when AD_SOURCE_MODE=ldap) ---
    # A dedicated, least-privilege read-only service account should be used here —
    # never a Domain Admin account. This connection only ever issues bind + search;
    # see app/adapters/ldap_adapter.py for the read-only contract.
    LDAP_SERVER: str = ""              # e.g. "dc01.corp.local"
    LDAP_PORT: int = 636               # 636 = LDAPS (default). 389 = plaintext, avoid outside a lab.
    LDAP_USE_SSL: bool = True
    LDAP_BASE_DN: str = ""             # e.g. "DC=corp,DC=local"
    LDAP_BIND_DN: str = ""             # e.g. "svc-ad-readonly@corp.local"
    LDAP_BIND_PASSWORD: str = ""
    LDAP_CONNECT_TIMEOUT_SECONDS: int = 10
    LDAP_PAGE_SIZE: int = 500          # bounded paged search, per Phase 13/14

    DATABASE_URL: str = "sqlite:///./ad_toolkit.db"

    # JWT
    JWT_SECRET: str = "dev-only-change-me-before-any-real-deployment"
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 60 * 8

    # Security scoring weights (must sum to something explainable, not hidden)
    SCORE_WEIGHT_CRITICAL: int = 15
    SCORE_WEIGHT_HIGH: int = 8
    SCORE_WEIGHT_MEDIUM: int = 3
    SCORE_WEIGHT_LOW: int = 1

    class Config:
        env_file = ".env"


settings = Settings()
