"""Read-only local case checks. Only aggregate counts leave this module's CLI."""
import hashlib
import json
import os
import re
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from .config import DATA_DIR

FIELDS = ("sha256", "original_sha256")

def matches(directory, digest):
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        return False
    try:
        if directory.is_symlink():
            return False
        path = directory / digest
        if not stat.S_ISREG(path.lstat().st_mode):
            return False
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return False
            h = hashlib.sha256()
            for chunk in iter(lambda: f.read(262144), b""):
                h.update(chunk)
            return h.hexdigest() == digest
    except OSError:
        return False

def verify_record(directory, row):
    result = dict.fromkeys(FIELDS, False)
    try:
        report = json.loads(row["report"])
        if report["id"] != row["id"]:
            return result
        saved = report["evidence"]
        checked = {}
        for field in FIELDS:
            digest = row[field]
            if isinstance(digest, str) and saved.get(field) == digest:
                if digest not in checked:
                    checked[digest] = matches(directory, digest)
                result[field] = checked[digest]
    except (ValueError, KeyError, AttributeError, TypeError, RecursionError):
        return dict.fromkeys(FIELDS, False)
    return result

def audit(root=DATA_DIR):
    from .review import assess
    db = Path(root).absolute() / "investigations.sqlite3"
    if db.is_symlink() or not db.is_file():
        raise ValueError("Expected an existing local database")
    totals = dict(cases=0, evidence_failures=0, report_errors=0, orphan_indicators=0)
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro", uri=True, timeout=5)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        conn.execute("BEGIN")
        if [r[0] for r in conn.execute("PRAGMA integrity_check")] != ["ok"]:
            raise ValueError("SQLite integrity check failed")
        totals["orphan_indicators"] = sum(1 for _ in conn.execute("PRAGMA foreign_key_check(indicators)"))
        for row in conn.execute("SELECT id,report,sha256,original_sha256,score,level FROM cases"):
            totals["cases"] += 1
            if not all(verify_record(db.parent/"evidence", row).values()):
                totals["evidence_failures"] += 1
            try:
                report = json.loads(row["report"])
                assess(report)
                if report["risk"]["score"] != row["score"] or report["risk"]["level"] != row["level"]:
                    totals["report_errors"] += 1
            except (KeyError, TypeError, AttributeError, ValueError, RecursionError):
                totals["report_errors"] += 1
    return totals

def main():
    try:
        result = audit()
    except (sqlite3.Error, OSError, ValueError):
        print("CHECK INCOMPLETE. Confirm the data directory and database are accessible.")
        return 2
    print(json.dumps(result))
    if any(value for key,value in result.items() if key != "cases"):
        print("REVIEW REQUIRED. Keep original files and investigate before upgrading.")
        return 1
    print("Local checks passed." if result["cases"] else "Empty database. No evidence checked.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
