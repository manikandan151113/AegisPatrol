"""Officer sign-in for the dashboard and API. Off by default (AUTH_REQUIRED=false).

When AUTH_REQUIRED=true:
- every /api/v1 route except health, auth config and login needs `Authorization: Bearer <token>`
- officer reviews are recorded under the signed-in officer, not a typed-in ID
- the app refuses to start without AUTH_SECRET (32+ characters) and an officers file

Officers live in a local JSON file (default data/private/officers.json, which .gitignore
already excludes) with scrypt password hashes. Tokens are HMAC-SHA256 signed, expire
(AUTH_SESSION_HOURS, default 8) and carry no secrets. Standard library only.

    python -m backend.orchestration.auth add-officer OFFICER_ID     # prompts for a password
    python -m backend.orchestration.auth disable-officer OFFICER_ID
    python -m backend.orchestration.auth list
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

OFFICER_ID_RE = re.compile(r"^[A-Za-z0-9._@\-]{1,128}$")
MIN_SECRET_LEN = 32
MIN_PASSWORD_LEN = 12
_SCRYPT = {"n": 2**14, "r": 8, "p": 1}
MAX_FAILURES = 5
LOCKOUT_SECONDS = 60


class AuthConfigError(Exception):
    """Auth is enabled but not safely configured. The app must not start."""


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, dklen=32, **_SCRYPT)
    return "scrypt${n}${r}${p}${salt}${dk}".format(
        **_SCRYPT, salt=base64.b64encode(salt).decode(), dk=base64.b64encode(dk).decode()
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_b64, dk_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        expected = base64.b64decode(dk_b64)
        dk = hashlib.scrypt(
            password.encode(), salt=base64.b64decode(salt_b64), dklen=len(expected), n=int(n), r=int(r), p=int(p)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, expected)


_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))  # equalises timing for unknown officers


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@dataclass(frozen=True)
class Session:
    officer_id: str
    expires_at: int


class OfficerAuth:
    def __init__(
        self,
        secret: str,
        officers_file: Path,
        *,
        session_seconds: int = 8 * 3600,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if len(secret) < MIN_SECRET_LEN:
            raise AuthConfigError(f"AUTH_SECRET must be at least {MIN_SECRET_LEN} characters.")
        if not officers_file.is_file():
            raise AuthConfigError(
                f"Officers file not found: {officers_file}. Add one with "
                "`python -m backend.orchestration.auth add-officer <id>`."
            )
        self._key = hashlib.sha256(b"aegispatrol-session-v1" + secret.encode()).digest()
        self._file = officers_file
        self._session_seconds = session_seconds
        self._clock = clock
        self._failures: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    # --- officers -------------------------------------------------------------------------
    def _officer(self, officer_id: str) -> dict | None:
        data = load_officers(self._file)
        o = data.get(officer_id)
        return o if o and not o.get("disabled") else None

    # --- tokens ---------------------------------------------------------------------------
    def issue(self, officer_id: str) -> tuple[str, int]:
        exp = int(self._clock()) + self._session_seconds
        payload = _b64(json.dumps({"sub": officer_id, "exp": exp, "n": secrets.token_hex(8)}).encode())
        sig = _b64(hmac.new(self._key, payload.encode(), hashlib.sha256).digest())
        return f"{payload}.{sig}", exp

    def verify_token(self, token: str) -> Session | None:
        try:
            payload, sig = token.split(".")
            good = _b64(hmac.new(self._key, payload.encode(), hashlib.sha256).digest())
            if not hmac.compare_digest(sig, good):
                return None
            claims = json.loads(_unb64(payload))
            officer_id, exp = claims["sub"], int(claims["exp"])
        except (ValueError, KeyError, TypeError):
            return None
        if exp <= self._clock() or not isinstance(officer_id, str) or self._officer(officer_id) is None:
            return None  # expired, or the officer was disabled after the token was issued
        return Session(officer_id, exp)

    # --- login ----------------------------------------------------------------------------
    def locked_for(self, officer_id: str) -> int:
        with self._lock:
            count, until = self._failures.get(officer_id, (0, 0.0))
            remaining = until - self._clock()
            return int(remaining) + 1 if count >= MAX_FAILURES and remaining > 0 else 0

    def login(self, officer_id: str, password: str) -> tuple[str, int] | None:
        """Returns (token, expires_at), or None. Callers must check locked_for() first."""
        officer = self._officer(officer_id) if OFFICER_ID_RE.match(officer_id or "") else None
        ok = verify_password(password, officer["password_hash"] if officer else _DUMMY_HASH) and officer is not None
        with self._lock:
            if ok:
                self._failures.pop(officer_id, None)
            else:
                count, _ = self._failures.get(officer_id, (0, 0.0))
                count += 1
                self._failures[officer_id] = (count, self._clock() + LOCKOUT_SECONDS if count >= MAX_FAILURES else 0.0)
        return self.issue(officer_id) if ok else None


# --- officers file ------------------------------------------------------------------------


def load_officers(path: Path) -> dict[str, dict]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    return {o["officer_id"]: o for o in raw.get("officers", [])}


def save_officers(path: Path, officers: dict[str, dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps({"officers": list(officers.values())}, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def add_officer(path: Path, officer_id: str, password: str) -> None:
    if not OFFICER_ID_RE.match(officer_id):
        raise ValueError("Officer ID may contain only letters, digits and . _ @ - (max 128).")
    if len(password) < MIN_PASSWORD_LEN:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LEN} characters.")
    officers = load_officers(path)
    officers[officer_id] = {"officer_id": officer_id, "password_hash": hash_password(password), "disabled": False}
    save_officers(path, officers)


def main(argv: list[str] | None = None) -> int:
    from backend.orchestration.settings import load_settings

    ap = argparse.ArgumentParser(prog="python -m backend.orchestration.auth")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("add-officer", "disable-officer"):
        sub.add_parser(name).add_argument("officer_id")
    sub.add_parser("list")
    args = ap.parse_args(argv)
    path = load_settings().officers_file

    try:
        if args.cmd == "add-officer":
            pw = getpass.getpass(f"New password for {args.officer_id} (min {MIN_PASSWORD_LEN} chars): ")
            if pw != getpass.getpass("Repeat password: "):
                print("Passwords did not match. Nothing changed.", file=sys.stderr)
                return 2
            add_officer(path, args.officer_id, pw)
            print(f"Officer {args.officer_id} saved to {path}")
        elif args.cmd == "disable-officer":
            officers = load_officers(path)
            if args.officer_id not in officers:
                print("No such officer.", file=sys.stderr)
                return 2
            officers[args.officer_id]["disabled"] = True
            save_officers(path, officers)
            print(f"Officer {args.officer_id} disabled; their sessions stop working immediately.")
        else:
            for o in load_officers(path).values():
                print(f"{o['officer_id']}{'  (disabled)' if o.get('disabled') else ''}")
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
