"""Configuration loaded exclusively from environment variables.

API keys are never hard-coded. Copy ``.env.example`` to ``.env`` and fill in
your own keys, or export the variables in your shell. When a key is missing
the corresponding source runs in clearly labelled demo mode.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # python-dotenv is optional at runtime
    pass


@dataclass(frozen=True)
class Settings:
    """Runtime settings for the three threat-intelligence sources."""

    virustotal_api_key: str | None
    abuseipdb_api_key: str | None
    otx_api_key: str | None
    request_timeout: float = 15.0

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            virustotal_api_key=os.getenv("VIRUSTOTAL_API_KEY") or None,
            abuseipdb_api_key=os.getenv("ABUSEIPDB_API_KEY") or None,
            otx_api_key=os.getenv("OTX_API_KEY") or None,
        )

    @property
    def demo_mode(self) -> bool:
        """True when at least one source has no key and uses demo data."""
        return not all(
            [self.virustotal_api_key, self.abuseipdb_api_key, self.otx_api_key]
        )
