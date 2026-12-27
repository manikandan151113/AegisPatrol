"""Backup, verify and restore the case database and evidence files, keeping evidence provable.

    python -m backend.orchestration.backup create  [--dest DIR]
    python -m backend.orchestration.backup verify  BACKUP_DIR
    python -m backend.orchestration.backup restore BACKUP_DIR [--db PATH] [--evidence DIR] [--replace]

- The database is copied with SQLite's online backup API, so it is consistent even while
  the app is running.
- Every copied file is listed with its SHA-256 in manifest.json.
- `verify` re-hashes every file AND checks every evidence row in the backed-up database
  against the hash recorded at capture time, so a backup that "copied fine" but broke the
  chain of custody is caught.
- `restore` verifies first, refuses to overwrite unless --replace, and with --replace moves
  the current files aside (never deletes them), then re-verifies the restored evidence.
- Backups contain sensitive evidence, so destinations inside the git repository are refused.

SQLite only (the project default). Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = "manifest.json"
DB_NAME = "aegispatrol.db"
EVIDENCE_DIR = "evidence"
FORMAT_VERSION = 1


class BackupError(Exception):
    """A backup or restore precondition failed; nothing was changed."""


@dataclass
class VerifyReport:
    ok: bool = True
    files_checked: int = 0
    evidence_rows_checked: int = 0
    problems: list[str] = field(default_factory=list)

    def fail(self, msg: str) -> None:
        self.ok = False
        self.problems.append(msg)


def _L(p: Path) -> Path:
    """Path usable past Windows' 260-character limit (deep evidence paths). No-op elsewhere."""
    if sys.platform != "win32":
        return p
    s = str(p)
    if s.startswith("\\\\?\\"):
        return p
    return Path("\\\\?\\" + os.path.abspath(s))


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with _L(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _now_tag() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sqlite_path_from_url(url: str) -> Path:
    if not url.startswith("sqlite:///"):
        raise BackupError("Only SQLite databases are supported by this backup tool.")
    return Path(url[len("sqlite:///"):])


def _refuse_inside_repo(dest: Path) -> None:
    dest = dest.resolve()
    if dest == REPO_ROOT or REPO_ROOT in dest.parents:
        raise BackupError(
            f"Refusing to write a backup inside the repository ({dest}). Backups contain "
            "evidence and must never be committed. Choose a folder outside the repo."
        )


def _safe_relative(rel: str) -> PurePosixPath:
    p = PurePosixPath(rel.replace("\\", "/"))
    if p.is_absolute() or ".." in p.parts or not p.parts:
        raise BackupError(f"Unsafe path in manifest: {rel!r}")
    return p


def _evidence_files(root: Path) -> list[str]:
    """Relative POSIX paths of every file under root. Refuses symlinks."""
    base = _L(root)
    if not base.exists():
        return []
    files = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        for name in dirnames + filenames:
            if os.path.islink(os.path.join(dirpath, name)):
                raise BackupError(f"Symlink found in evidence folder, refusing to follow: {name}")
        for name in filenames:
            files.append(Path(os.path.relpath(os.path.join(dirpath, name), base)).as_posix())
    return sorted(files)


def create_backup(db_path: Path, evidence_root: Path, dest_parent: Path) -> Path:
    if not db_path.is_file():
        raise BackupError(f"Database not found: {db_path}")
    _refuse_inside_repo(dest_parent)
    target = dest_parent / f"aegispatrol-backup-{_now_tag()}"
    if target.exists():
        raise BackupError(f"Backup folder already exists: {target}")
    staging = dest_parent / (target.name + ".partial")
    staging.mkdir(parents=True)
    try:
        src = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        dst = sqlite3.connect(staging / DB_NAME)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()

        entries = [{"path": DB_NAME, "sha256": _sha256(staging / DB_NAME)}]
        for rel in _evidence_files(evidence_root):
            out = staging / EVIDENCE_DIR / rel
            _L(out.parent).mkdir(parents=True, exist_ok=True)
            shutil.copy2(_L(evidence_root / rel), _L(out))
            entries.append({"path": f"{EVIDENCE_DIR}/{rel}", "sha256": _sha256(out)})

        manifest = {
            "format_version": FORMAT_VERSION,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "source_db": str(db_path),
            "source_evidence_root": str(evidence_root),
            "files": entries,
        }
        (staging / MANIFEST).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        report = verify_backup(staging)
        if not report.ok:
            raise BackupError("New backup failed verification: " + "; ".join(report.problems[:5]))
        staging.rename(target)  # only a fully verified backup gets its final name
        return target
    except BaseException:
        shutil.rmtree(_L(staging), ignore_errors=True)
        raise


def _check_evidence_rows(db_file: Path, evidence_root: Path, report: VerifyReport) -> None:
    con = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True)
    try:
        rows = con.execute("SELECT id, storage_path, sha256_hash FROM evidence").fetchall()
    except sqlite3.DatabaseError as exc:
        report.fail(f"Database unreadable: {exc}")
        return
    finally:
        con.close()
    root = evidence_root.resolve()
    for ev_id, storage_path, expected in rows:
        report.evidence_rows_checked += 1
        try:
            rel = _safe_relative(storage_path)
        except BackupError:
            report.fail(f"Evidence {ev_id}: unsafe storage path")
            continue
        f = root / Path(*rel.parts)  # _safe_relative already rejected absolute paths and ".."
        if os.path.islink(_L(f)) or not _L(f).is_file():
            report.fail(f"Evidence {ev_id}: file missing")
        elif _sha256(f) != (expected or "").lower():
            report.fail(f"Evidence {ev_id}: SHA-256 does not match the hash recorded at capture")


def verify_backup(backup_dir: Path) -> VerifyReport:
    report = VerifyReport()
    mf = backup_dir / MANIFEST
    if not mf.is_file():
        report.fail("manifest.json missing")
        return report
    try:
        manifest = json.loads(mf.read_text(encoding="utf-8"))
        files = manifest["files"]
    except (ValueError, KeyError) as exc:
        report.fail(f"manifest.json unreadable: {exc}")
        return report
    listed = set()
    for entry in files:
        try:
            rel = _safe_relative(entry["path"])
        except BackupError as exc:
            report.fail(str(exc))
            continue
        listed.add(rel.as_posix())
        p = backup_dir / Path(*rel.parts)
        report.files_checked += 1
        if not _L(p).is_file():
            report.fail(f"{rel}: missing from backup")
        elif _sha256(p) != entry["sha256"]:
            report.fail(f"{rel}: changed since the backup was made")
    extra = [
        f"{EVIDENCE_DIR}/{rel}"
        for rel in _evidence_files(backup_dir / EVIDENCE_DIR)
        if f"{EVIDENCE_DIR}/{rel}" not in listed
    ]
    for e in extra:
        report.fail(f"{e}: not listed in manifest")
    if (backup_dir / DB_NAME).is_file():
        _check_evidence_rows(backup_dir / DB_NAME, backup_dir / EVIDENCE_DIR, report)
    else:
        report.fail(f"{DB_NAME} missing from backup")
    return report


def restore_backup(backup_dir: Path, db_path: Path, evidence_root: Path, *, replace: bool = False) -> VerifyReport:
    pre = verify_backup(backup_dir)
    if not pre.ok:
        raise BackupError("Backup failed verification; nothing restored: " + "; ".join(pre.problems[:5]))
    existing = [p for p in (db_path, evidence_root) if p.exists() and (p.is_file() or any(p.iterdir()))]
    if existing and not replace:
        raise BackupError(
            "Target already has data: " + ", ".join(map(str, existing)) + ". Stop the app and re-run with "
            "--replace to move the current files aside (they are kept, not deleted)."
        )
    tag = _now_tag()
    for p in existing:
        p.rename(p.with_name(f"{p.name}.pre-restore-{tag}"))
    for suffix in ("-wal", "-shm", "-journal"):  # stale SQLite side files would corrupt the restored DB
        side = db_path.with_name(db_path.name + suffix)
        if side.exists():
            side.rename(side.with_name(f"{side.name}.pre-restore-{tag}"))

    db_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(backup_dir / DB_NAME, db_path)
    src_ev = backup_dir / EVIDENCE_DIR
    if src_ev.exists():
        shutil.copytree(_L(src_ev), _L(evidence_root))
    else:
        evidence_root.mkdir(parents=True, exist_ok=True)

    post = VerifyReport()
    _check_evidence_rows(db_path, evidence_root, post)
    return post


def _default_targets() -> tuple[Path, Path]:
    from backend.database.connection import DATABASE_URL
    from backend.orchestration.settings import load_settings

    return sqlite_path_from_url(DATABASE_URL), load_settings().evidence_root


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m backend.orchestration.backup", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create", help="Make a verified backup")
    c.add_argument("--dest", type=Path, default=REPO_ROOT.parent / "AegisPatrol-backups")
    v = sub.add_parser("verify", help="Re-check a backup's files and evidence hashes")
    v.add_argument("backup_dir", type=Path)
    r = sub.add_parser("restore", help="Restore a verified backup")
    r.add_argument("backup_dir", type=Path)
    r.add_argument("--db", type=Path)
    r.add_argument("--evidence", type=Path)
    r.add_argument("--replace", action="store_true", help="Move current data aside, then restore")
    args = ap.parse_args(argv)

    try:
        if args.cmd == "create":
            db, ev = _default_targets()
            out = create_backup(db, ev, args.dest)
            print(f"Backup created and verified: {out}")
            return 0
        if args.cmd == "verify":
            rep = verify_backup(args.backup_dir)
        else:
            db, ev = _default_targets()
            rep = restore_backup(args.backup_dir, args.db or db, args.evidence or ev, replace=args.replace)
            print("Restored." if rep.ok else "Restored, but evidence checks FAILED:")
        print(f"Files checked: {rep.files_checked}, evidence rows checked: {rep.evidence_rows_checked}")
        for p in rep.problems:
            print(f"  PROBLEM: {p}")
        print("OK: every evidence file matches its recorded hash." if rep.ok else "NOT OK.")
        return 0 if rep.ok else 1
    except BackupError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
