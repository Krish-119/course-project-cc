"""Centralized environment-driven configuration for AIOps platform services."""

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    ops_db_url: str = "postgresql://ops_runtime:dev_ops_runtime_change_me@localhost:5433/ops_db"
    ops_db_admin_url: str = "postgresql://ops_api:dev_ops_api_change_me@localhost:5433/ops_db"
    app_db_url: str = "postgresql://app_reader:dev_app_reader_change_me@localhost:5432/app_db"

    jwt_secret: str = "dev-only-change-in-k8s-secret-aiops-jwt-key-32b"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480
    cookie_name: str = "aiops_session"
    csrf_cookie_name: str = "aiops_csrf"
    cookie_secure: bool = False

    verifier_hmac_secret: str = "dev-only-change-in-k8s-secret-verifier-hmac-key"
    verifier_service_token: str = "dev-only-verifier-service-token"

    prometheus_url: str = "http://localhost:9090"
    loki_url: str = "http://localhost:3100"
    tempo_url: str = "http://localhost:3200"

    booking_gateway_url: str = "http://127.0.0.1:18001"
    availability_service_url: str = "http://127.0.0.1:18002"
    reservation_service_url: str = "http://127.0.0.1:18003"

    minio_endpoint: str = "http://localhost:9000"
    minio_access_key: str = "minioadmin"
    minio_secret_key: str = "minioadmin"
    minio_bucket: str = "aiops-evidence"
    bundle_local_dir: str = "./data/bundles"

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    log_level: str = "INFO"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
