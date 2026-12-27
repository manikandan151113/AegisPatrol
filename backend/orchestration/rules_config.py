"""Loads and checks the editable scoring rules (config/risk_rules.json).

Authorised staff change weights, limits, phrases, protected names, gateways and categories in that
file, with no code change. A broken file is refused with a clear message, never half-applied.
RISK_RULES_FILE points to a different file.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

DEFAULT_RULES_FILE = Path(__file__).resolve().parents[2] / "config" / "risk_rules.json"
_CODE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")


class RulesConfigError(Exception):
    """The rules file is missing or invalid."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Rule(_Strict):
    title: str = Field(min_length=1, max_length=200)
    weight: float = Field(gt=0, le=10, allow_inf_nan=False)
    enabled: bool = True


class PhraseRule(Rule):
    """A new red flag that needs no code: present when any phrase is on the page."""

    code: str
    category: Literal["website", "payment"]
    phrases: list[str] = Field(min_length=1, max_length=100)


class Band(_Strict):
    from_: float = Field(alias="from", ge=0, le=100)
    level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class Approval(_Strict):
    status: Literal["PROVISIONAL", "APPROVED"]
    approved_by: str | None = None
    approved_on: str | None = None

    @model_validator(mode="after")
    def _named(self) -> "Approval":
        if self.status == "APPROVED" and not (self.approved_by and self.approved_on):
            raise ValueError("An APPROVED rules file must say who approved it and when.")
        return self


class Overall(_Strict):
    website_share: float = Field(gt=0, le=1)
    payment_share: float = Field(gt=0, le=1)


class ProtectedName(_Strict):
    name: str = Field(min_length=3)
    aliases: list[str] = []
    domains: list[str] = Field(min_length=1)


class RulesConfig(_Strict):
    version: str
    about: str = ""
    approval: Approval
    bands: list[Band] = Field(min_length=1)
    overall: Overall
    website_rules: dict[str, Rule] = Field(min_length=1)
    payment_rules: dict[str, Rule] = Field(min_length=1)
    custom_phrase_rules: list[PhraseRule] = []
    protected_names: list[ProtectedName] = []
    gateways: dict[str, list[str]] = {}
    unauthorised_gateways: list[str] = []
    categories: dict[str, str] = Field(min_length=1)
    ai_category_map: dict[str, str] = {}
    fingerprint: str = ""

    @model_validator(mode="after")
    def _consistent(self) -> "RulesConfig":
        if min(b.from_ for b in self.bands) != 0:
            raise ValueError("The lowest band must start at 0.")
        codes = [*self.website_rules, *self.payment_rules, *(r.code for r in self.custom_phrase_rules)]
        bad = [c for c in codes if not _CODE.match(c)]
        if bad or len(codes) != len(set(codes)):
            raise ValueError(f"Rule codes must be unique capitals, digits and _ (problem: {bad or 'duplicate'}).")
        unknown = set(self.ai_category_map.values()) - set(self.categories)
        if unknown:
            raise ValueError(f"ai_category_map uses unknown categories: {sorted(unknown)}")
        return self

    def catalogue(self, category: str) -> dict[str, dict[str, object]]:
        """Enabled rules in the shape the scoring formula expects."""
        base = self.website_rules if category == "website" else self.payment_rules
        rules = {c: r for c, r in base.items() if r.enabled}
        rules.update({r.code: r for r in self.custom_phrase_rules if r.enabled and r.category == category})
        return {c: {"title": r.title, "weight": r.weight} for c, r in rules.items()}

    @property
    def thresholds(self) -> tuple[tuple[float, str], ...]:
        return tuple((b.from_, b.level) for b in self.bands)


def rules_path() -> Path:
    raw = (os.getenv("RISK_RULES_FILE") or "").strip()
    return Path(raw) if raw else DEFAULT_RULES_FILE


def load_rules(path: Path | None = None) -> RulesConfig:
    path = path or rules_path()
    try:
        raw = path.read_bytes()
        config = RulesConfig.model_validate(json.loads(raw.decode("utf-8-sig")))
    except OSError as exc:
        raise RulesConfigError(f"Can't read the rules file {path.name}: {exc.strerror}.") from exc
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"]) or "file"
        raise RulesConfigError(f"The rules file {path.name} is invalid at {where}: {first['msg']}") from exc
    except ValueError as exc:
        raise RulesConfigError(f"The rules file {path.name} isn't valid JSON: {exc}") from exc
    return config.model_copy(update={"fingerprint": hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()[:8]})
