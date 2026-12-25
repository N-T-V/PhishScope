import hashlib
import ipaddress
import re
import unicodedata
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit
from email.utils import parseaddr
from pathlib import Path

URL_RE = re.compile(r'https?://[^\s<>"\x27]+', re.IGNORECASE)
EMAIL_RE = re.compile(r'(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,63}\b')
IP_RE = re.compile(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])')
DOMAIN_RE = re.compile(r'(?i)\b(?:[a-z0-9\-]+\.)+[a-z]{2,63}\b')

def utcnow():
    return datetime.now(timezone.utc).isoformat()

def hashes(data):
    return {n: hashlib.new(n, data).hexdigest() for n in ("md5", "sha1", "sha256")}

def clean(value, size=1000):
    return str(value or "").replace("\x00", "")[:size]

def safe_filename(value):
    return clean(str(value or "unnamed").replace("\\", "/").split("/")[-1], 200) or "unnamed"

def address(value):
    name, addr = parseaddr(str(value or ""))
    return clean(name), clean(addr).lower()

def domain(addr):
    host = addr.rsplit("@", 1)[-1].strip().strip(".").lower() if "@" in addr else ""
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return ""

def host_of(url):
    try:
        h = urlsplit(url).hostname or ""
        return h.rstrip(".").lower().encode("idna").decode("ascii")
    except (ValueError, UnicodeError):
        return ""

def canonical_url(url):
    url = str(url).strip().rstrip(".,;!?)]}").replace("\n", "").replace("\r", "")
    try:
        u = urlsplit(url)
        if u.scheme.lower() not in ("http", "https") or not u.hostname:
            return None
        if any(ord(c) < 32 for c in url) or len(url) > 4096:
            return None
        return urlunsplit((u.scheme.lower(), u.netloc, u.path or "/", u.query, ""))
    except ValueError:
        return None

def defang(value):
    return str(value).replace("https://", "hxxps://").replace("http://", "hxxp://").replace(".", "[.]")

def ips(text):
    found = set()
    candidates = IP_RE.findall(text) + re.findall(r'(?i)(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])', text)
    for x in candidates:
        try:
            ip = ipaddress.ip_address(x)
            found.add(str(ip))
        except ValueError:
            pass
    return sorted(found)

def public_ip(value):
    try:
        p = ipaddress.ip_address(value)
        return p.is_global and not p.is_multicast
    except ValueError:
        return False

def finding(code, category, severity, points, title, evidence, recommendation):
    return {"code": code, "category": category, "severity": severity, "points": points,
            "title": title, "evidence": clean(evidence, 1200), "recommendation": recommendation}

def dedupe_findings(items):
    seen = set()
    out = []
    for item in items:
        key = (item["code"], item["evidence"])
        if key not in seen:
            out.append(item)
            seen.add(key)
    return out

def score_findings(items):
    # Cap each rule family so repeated URLs cannot dominate the score.
    caps = {}
    for item in items:
        code = item["code"]
        caps[code] = max(caps.get(code, 0), item["points"])
    remaining=100
    used=set()
    for item in sorted(items,key=lambda x:-x["points"]):
        code=item["code"]
        item["contribution"]=min(remaining,caps[code]) if code not in used else 0
        item["basis"]="header claim" if code.startswith("auth_") else "scanner" if code in ("clamav_match","yara_match","office_macro") else "heuristic"
        remaining-=item["contribution"]
        item["confidence_basis"]="review only" if item["points"]==0 else "reported" if item["basis"]=="header claim" else "tool indication" if item["basis"]=="scanner" else "rule match"
        used.add(code)
    score = min(100, sum(caps.values()))
    return score, "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"
