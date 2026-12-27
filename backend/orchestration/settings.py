"""Runtime settings for the orchestration layer, read from environment variables.

Every value has a safe local default and is documented in `.env.example`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _int_env(name: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}.") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}, got {value}.")
    return value


def _origins_env() -> tuple[str, ...]:
    raw = os.getenv("ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    return tuple(o.strip() for o in raw.split(",") if o.strip())


def _evidence_root() -> Path:
    raw = os.getenv("EVIDENCE_STORAGE_DIR", "./evidence")
    path = Path(raw)
    return path if path.is_absolute() else (REPO_ROOT / path).resolve()


def _bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    value = raw.strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"{name} must be true or false, got {raw!r}.")


def _risk_rules_profile() -> str:
    value = (os.getenv("RISK_RULES_PROFILE") or "official").strip().lower()
    if value not in ("official", "provisional"):
        raise ValueError(f"RISK_RULES_PROFILE must be official or provisional, got {value!r}.")
    return value


def _officers_file() -> Path:
    raw = os.getenv("OFFICERS_FILE", "./data/private/officers.json")  # data/private/ is git-ignored
    path = Path(raw)
    return path if path.is_absolute() else (REPO_ROOT / path).resolve()


@dataclass(frozen=True)
class OrchestrationSettings:
    evidence_root: Path = field(default_factory=_evidence_root)
    allowed_origins: tuple[str, ...] = field(default_factory=_origins_env)
    investigation_timeout_seconds: int = field(
        default_factory=lambda: _int_env("INVESTIGATION_TIMEOUT_SECONDS", 30, minimum=1, maximum=60)
    )
    max_redirects: int = field(default_factory=lambda: _int_env("MAX_REDIRECTS", 5, minimum=0, maximum=5))
    max_targets_per_case: int = field(
        default_factory=lambda: _int_env("MAX_TARGETS_PER_CASE", 3, minimum=1, maximum=10)
    )
    max_upload_bytes: int = field(
        default_factory=lambda: _int_env(
            "MAX_UPLOAD_BYTES", 10 * 1024 * 1024, minimum=1024, maximum=200 * 1024 * 1024
        )
    )

    # "official" (default): score only with Person A's approved catalogue; no score until it is filled in.
    # "provisional": score with config/risk_rules.json meanwhile, labelled provisional.
    risk_rules_profile: str = field(default_factory=_risk_rules_profile)

    # Repeat checks of sites an officer chose to monitor (see monitoring.py).
    monitoring_enabled: bool = field(default_factory=lambda: _bool_env("MONITORING_ENABLED", True))

    # Agentic follow-up steps (see planner.py): hard limits the model cannot change.
    agent_max_steps: int = field(default_factory=lambda: _int_env("AGENT_MAX_STEPS", 2, minimum=0, maximum=5))
    agent_time_budget_seconds: int = field(
        default_factory=lambda: _int_env("AGENT_TIME_BUDGET_SECONDS", 240, minimum=10, maximum=1800)
    )
    # Officer sign-in (see backend/orchestration/auth.py). Off by default for local demos.
    auth_required: bool = field(default_factory=lambda: _bool_env("AUTH_REQUIRED", False))
    auth_secret: str = field(default_factory=lambda: os.getenv("AUTH_SECRET", ""), repr=False)
    officers_file: Path = field(default_factory=_officers_file)
    session_hours: int = field(default_factory=lambda: _int_env("AUTH_SESSION_HOURS", 8, minimum=1, maximum=24))


def load_settings() -> OrchestrationSettings:
    return OrchestrationSettings()
