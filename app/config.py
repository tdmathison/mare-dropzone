import os
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


DEFAULT_ENV_FILE = Path(__file__).resolve().parents[1] / ".env"


class Settings(BaseSettings):
    app_name: str = "MARE DropZone"
    environment: str = "development"
    database_url: str = "sqlite:///./data/database/dropzone.db"
    storage_path: Path = Path("./data/files")
    max_upload_bytes: int = 10 * 1024 * 1024 * 1024
    upload_chunk_bytes: int = 1024 * 1024
    max_paste_bytes: int = 1024 * 1024
    feature_encryption_key: SecretStr | None = None
    sandbox_requests_allowed: bool = True
    joesandbox_endpoints: str = ""
    joesandbox_status_lookup_allowed: bool = False
    joesandbox_report_check_allowed: bool = False
    virustotal_enabled: bool = False
    virustotal_api_key: SecretStr = SecretStr("")
    virustotal_max_bytes: int = Field(default=100 * 1024 * 1024, gt=0)
    virustotal_connect_timeout: float = Field(default=5, gt=0, le=60)
    virustotal_timeout: float = Field(default=120, gt=0, le=900)
    virustotal_concurrency: int = Field(default=1, ge=1, le=8)
    virustotal_queue_limit: int = Field(default=16, ge=1, le=128)
    virustotal_disk_reserve_bytes: int = Field(default=256 * 1024 * 1024, ge=0)

    session_secret: str = "CHANGE-ME-WITH-A-RANDOM-SECRET"
    session_https_only: bool = False
    session_max_age: int = 12 * 60 * 60

    # Comma-separated Host headers accepted by Starlette TrustedHostMiddleware.
    allowed_hosts: str = "localhost,127.0.0.1"
    enable_docs: bool = True

    model_config = SettingsConfigDict(
        env_file=DEFAULT_ENV_FILE,
        env_prefix="DROPZONE_",
        extra="ignore",
    )

    @property
    def allowed_host_list(self) -> list[str]:
        hosts = [item.strip() for item in self.allowed_hosts.split(",") if item.strip()]
        return hosts or ["localhost", "127.0.0.1"]

    @property
    def is_production(self) -> bool:
        return self.environment.strip().lower() == "production"

    def validate_runtime(self) -> None:
        if not self.is_production:
            return
        if self.session_secret == "CHANGE-ME-WITH-A-RANDOM-SECRET" or len(self.session_secret) < 32:
            raise RuntimeError("Production requires a strong DROPZONE_SESSION_SECRET (32+ characters).")
        if not self.session_https_only:
            raise RuntimeError("Production requires DROPZONE_SESSION_HTTPS_ONLY=true.")
        if "*" in self.allowed_host_list:
            raise RuntimeError("Production must not use '*' in DROPZONE_ALLOWED_HOSTS.")


settings = Settings(_env_file=os.environ.get("DROPZONE_ENV_FILE", DEFAULT_ENV_FILE))
