"""Verified case store copy. Always restore to a new directory."""
import argparse
from contextlib import closing
from pathlib import Path
import shutil
import sqlite3
from .integrity import audit, matches, FIELDS
from .config import DATA_DIR

def copy_store(source, target):
    source=Path(source).resolve()
    target=Path(target).absolute()
    if target.resolve().is_relative_to(source):
        raise ValueError("Use a destination outside the original directory")
    name="investigations.sqlite3"
    db=source/name
    if db.is_symlink() or not db.is_file():
        raise ValueError("Database unavailable")
    target.mkdir(mode=0o700)
    try:
        evidence=target/"evidence"
        evidence.mkdir(mode=0o700)
        with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as src, closing(sqlite3.connect(target/name)) as dst:
            src.backup(dst)
            for (digest,) in dst.execute("SELECT sha256 FROM cases UNION SELECT original_sha256 FROM cases"):
                if not matches(source/"evidence",digest):
                    raise ValueError("Evidence verification failed")
                shutil.copyfile(source/"evidence"/digest,evidence/digest)
        result=audit(target)
        if any(v for k,v in result.items() if k!="cases"):
            raise ValueError("Snapshot failed local checks")
        return result
    except BaseException:
        shutil.rmtree(target)
        raise

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination",type=Path)
    parser.add_argument("--source",type=Path,default=DATA_DIR)
    args=parser.parse_args()
    print(copy_store(args.source,args.destination))
