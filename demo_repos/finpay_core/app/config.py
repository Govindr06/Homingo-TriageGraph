"""Application configuration wrapper."""

import os


class Settings:
    APP_ENV = os.getenv("APP_ENV", "production")
    ENABLE_LEGACY_YAML_IMPORT = os.getenv("ENABLE_LEGACY_YAML_IMPORT", "false").lower() == "true"
    DISABLE_SSRF_GUARD = os.getenv("DISABLE_SSRF_GUARD", "false").lower() == "true"
    REQUIRE_ADMIN_AUTH = os.getenv("REQUIRE_ADMIN_AUTH", "true").lower() == "true"


settings = Settings()
