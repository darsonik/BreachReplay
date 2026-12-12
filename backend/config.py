from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT_DIR / "backend"
DATA_DIR = BACKEND_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

load_dotenv(ROOT_DIR / ".env")


@dataclass
class Settings:
    subq_api_key: str = os.getenv("SUBQ_API_KEY", "").strip()
    subq_base_url: str = os.getenv("SUBQ_BASE_URL", "https://api.subq.ai/v1").rstrip("/")
    # Always use explicit versioned IDs so Snap and Savant use their Separate rate-limit pools
    savant_model: str = os.getenv("SUBQ_SAVANT_MODEL", "subq-savant-1.4").strip()
    snap_model: str = os.getenv("SUBQ_SNAP_MODEL", "subq-snap-1.3").strip()
    target_raw_tokens: int = int(os.getenv("BREACHREPLAY_TARGET_RAW_TOKENS", "3800000"))
    target_packed_tokens: int = int(os.getenv("BREACHREPLAY_TARGET_PACKED_TOKENS", "2400000"))

    def resolve_api_key(self, override_key: str | None = None) -> str:
        if override_key and override_key.strip():
            return override_key.strip()
        # Re-read environment / .env dynamically in case user just added it
        load_dotenv(ROOT_DIR / ".env", override=True)
        return os.getenv("SUBQ_API_KEY", self.subq_api_key).strip()


settings = Settings()
