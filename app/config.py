import os
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "MARE DropZone"
    environment: str = "development"
    database_url: str = "sqlite:///./data/database/dropzone.db"
    storage_path: Path = Path("./data/files")
    max_upload_bytes: int = 10 * 1024 * 1024 * 1024
    upload_chunk_bytes: int = 1024 * 1024
    max_paste_bytes: int = 1024 * 1024

    session_secret: str = "CHANGE-ME-WITH-A-RANDOM-SECRET"
    session_https_only: bool = False
    session_max_age: int = 12 * 60 * 60

    # Comma-separated Host headers accepted by Starlette TrustedHostMiddleware.
    allowed_hosts: str = "localhost,127.0.0.1"
    enable_docs: bool = True

    model_config = SettingsConfigDict(
        env_file=".env",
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


settings = Settings(_env_file=os.environ.get("DROPZONE_ENV_FILE", ".env"))
