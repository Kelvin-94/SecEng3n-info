"""
Configuration loader — SecEng3N-info
Loads settings from environment / .env file.
"""

import os
from dataclasses import dataclass
from dotenv import load_dotenv

load_dotenv()


@dataclass
class Config:
    geogreepy_api_key: str = ""
    request_timeout: int = 10
    log_level: str = "INFO"
    tool_version: str = "1.0.0"
    passive_mode: bool = True

    @classmethod
    def load(cls) -> "Config":
        return cls(
            geogreepy_api_key=os.getenv("GEOGREEPY_API_KEY", ""),
            request_timeout=int(os.getenv("REQUEST_TIMEOUT", "10")),
            log_level=os.getenv("LOG_LEVEL", "INFO"),
            tool_version=os.getenv("TOOL_VERSION", "1.0.0"),
            passive_mode=os.getenv("PASSIVE_MODE", "true").lower() == "true",
        )


# Global config instance
config = Config.load()
