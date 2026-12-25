from pathlib import Path
import os

MAX_EMAIL = 16 * 1024 * 1024
MAX_BATCH = 12
MAX_PARTS = 200
MAX_TEXT = 256_000
MAX_ATTACHMENT = 12 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 250
MAX_SCAN_SECONDS = 20
MAX_URLS = 300
MAX_MBOX_MESSAGES = 100
DATA_DIR = Path(os.environ.get("MAILEVIDENCE_HOME") or (Path.home() / ".mailevidence")).expanduser()
RULE_DIR = Path(__file__).resolve().parent / "rules"
