"""Local intelligence import and explicit opt-in passive reputation lookups."""
import csv
import json
import os
import time
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit
from .utils import canonical_url, public_ip, utcnow, clean
import ipaddress
import re

TTL={"virustotal":86400,"urlscan":21600,"urlhaus":21600,"abuseipdb":43200,"malwarebazaar":86400}
TYPES={"url","domain","ip","email","md5","sha1","sha256"}
def normalize(typ,value):
    value=str(value).strip()
    if typ=="url": return canonical_url(value)
    if typ=="ip":
        try: return str(ipaddress.ip_address(value))
        except ValueError: return None
    if typ in {"md5","sha1","sha256"}:
        n={"md5":32,"sha1":40,"sha256":64}[typ]
        return value.lower() if re.fullmatch(r"[a-fA-F0-9]{"+str(n)+"}",value) else None
    if typ=="domain":
        try:
            v=value.lower().rstrip(".").encode("idna").decode()
            return v if len(v)<=253 and "." in v and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",x) for x in v.split(".")) else None
        except UnicodeError: return None
    if typ=="email":
        return value.lower() if "@" in value and len(value)<=320 else None
    return None

def import_csv(store,path):
    count=0; skipped=0
    with open(path,encoding="utf-8-sig",newline="") as f, store.connect() as c:
        reader=csv.DictReader(f)
        if not {"type","value","source","verdict"}.issubset(reader.fieldnames or []):
            raise ValueError("CSV requires type,value,source,verdict; optional detail.")
        for row in reader:
            typ=(row.get("type") or "").strip().lower()
            v=normalize(typ,row.get("value") or "")
            verdict=(row.get("verdict") or "").lower().strip()
            source=clean(row.get("source"),100)
            if not v or not source or verdict not in {"malicious","suspicious","benign","unknown"}:
                skipped+=1; continue
            c.execute("INSERT OR REPLACE INTO intel VALUES(?,?,?,?,?,?)",(typ,v,source,verdict,clean(row.get("detail"),1000),utcnow()))
            count+=1
    return {"imported":count,"skipped":skipped}

def _lookup_request(provider,typ,value,key):
    # Fixed allowlisted endpoints only. Never connect to URLs found in an email.
    import httpx
    with httpx.Client(timeout=10,follow_redirects=False,trust_env=False) as client:
        if provider=="virustotal":
            response=client.get("https://www.virustotal.com/api/v3/files/"+quote(value,safe=""),headers={"x-apikey":key,"Accept":"application/json"})
        elif provider=="abuseipdb":
            response=client.get("https://api.abuseipdb.com/api/v2/check",params={"ipAddress":value,"maxAgeInDays":30},headers={"Key":key,"Accept":"application/json"})
        elif provider=="malwarebazaar":
            response=client.post("https://mb-api.abuse.ch/api/v1/",data={"query":"get_info","hash":value},headers={"Auth-Key":key})
        elif provider=="urlhaus":
            response=client.post("https://urlhaus-api.abuse.ch/v1/url/",data={"url":value},headers={"Auth-Key":key,"Accept":"application/json"})
        elif provider=="urlscan":
            response=client.get("https://urlscan.io/api/v1/search/",params={"q":"domain:"+value,"size":10},headers={"API-Key":key,"Accept":"application/json"})
        else:
            return {"status":"unsupported"}
        if response.status_code!=200:
            return {"status":"not_found" if response.status_code==404 else "rate_limited" if response.status_code==429 else "error","http_status":response.status_code}
        if len(response.content)>2_000_000: return {"status":"error","detail":"Response limit exceeded"}
        payload=response.json()
        if provider=="malwarebazaar":
            if payload.get("query_status")=="hash_not_found": return {"status":"not_found"}
            if payload.get("query_status")=="ok" and any(x.get("sha256_hash")==value for x in payload.get("data",[])):
                return {"status":"ok","verdict":"malicious","detail":"Exact SHA-256 match in MalwareBazaar. Review attribution."}
            return {"status":"error"}
        if provider=="virustotal":
            stats=payload.get("data",{}).get("attributes",{}).get("last_analysis_stats",{})
            if not stats: return {"status":"no_data"}
            malicious=int(stats.get("malicious",0))
            suspicious=int(stats.get("suspicious",0))
            return {"status":"ok","verdict":"malicious" if malicious>=3 else "suspicious" if malicious or suspicious else "unknown",
                    "detail":f"Engine detections: malicious={malicious}, suspicious={suspicious}. Not a final verdict."}
        if provider=="urlhaus":
            status=payload.get("query_status")
            if status=="no_results": return {"status":"not_found"}
            if status!="ok": return {"status":"error","detail":"Provider did not return a matching entry."}
            return {"status":"ok","verdict":"malicious","detail":"URLhaus has a matching malware URL entry. Recorded status: "+clean(payload.get("url_status"),80)+"; validate freshness."}
        if provider=="urlscan":
            n=len(payload.get("results",[]))
            if not n: return {"status":"not_found"}
            return {"status":"ok","verdict":"unknown","detail":f"{n} historical scan result(s) returned. Presence is not a malicious verdict."}
        item=payload.get("data",{})
        score=item.get("abuseConfidenceScore")
        if score is None: return {"status":"no_data"}
        return {"status":"ok","verdict":"suspicious" if score>=50 else "unknown","detail":f"Reported IP abuse confidence {score}/100; IP attribution is not proof."}

def passive_lookup(store,provider,typ,value,consent=False,requester=None):
    if not consent: raise ValueError("Explicit consent is required: this sends an indicator to a third party.")
    if provider not in TTL: raise ValueError("Unsupported provider.")
    value=normalize(typ,value)
    if not value or (provider=="malwarebazaar" and typ!="sha256") or (provider=="virustotal" and typ not in {"md5","sha1","sha256"}) or (provider=="abuseipdb" and (typ!="ip" or not public_ip(value))) or (provider=="urlhaus" and typ!="url") or (provider=="urlscan" and typ!="domain"):
        raise ValueError("Indicator type is not accepted by this provider.")
    if provider=="urlhaus":
        u=urlsplit(value)
        if u.username is not None or u.query:
            raise ValueError("URLs with credentials or query strings are not sent to external providers.")
    envkey={"malwarebazaar":"MALWAREBAZAAR_AUTH_KEY","virustotal":"VT_API_KEY","abuseipdb":"ABUSEIPDB_API_KEY","urlhaus":"URLHAUS_AUTH_KEY","urlscan":"URLSCAN_API_KEY"}[provider]
    key=os.environ.get(envkey)
    if not key: return {"status":"unconfigured","provider":provider}
    cachekey=provider+":"+typ+":"+value
    day=datetime.now(timezone.utc).date().isoformat()
    with store.connect() as c:
        row=c.execute("SELECT created,result FROM provider_cache WHERE key=?",(cachekey,)).fetchone()
        if row and time.time()-row[0]<TTL[provider]:
            return {**json.loads(row[1]),"cached":True}
        c.execute("BEGIN IMMEDIATE")
        row=c.execute("SELECT used FROM provider_usage WHERE provider=? AND day=?",(provider,day)).fetchone()
        # Conservative project budgets, not provider entitlements.
        if row and row[0]>=50: return {"status":"local_budget_exhausted","provider":provider}
        # Persist a last request marker to enforce a conservative minimum spacing.
        last=c.execute("SELECT created FROM provider_cache WHERE key=?",(provider+":last_request",)).fetchone()
        if last and time.time()-last[0]<16: return {"status":"local_rate_limited","provider":provider}
        c.execute("INSERT INTO provider_usage VALUES(?,?,1) ON CONFLICT(provider,day) DO UPDATE SET used=used+1",(provider,day))
        c.execute("INSERT OR REPLACE INTO provider_cache VALUES(?,?,?)",(provider+":last_request",time.time(),"{}"))
    try:
        result=(requester or _lookup_request)(provider,typ,value,key)
    except Exception:
        result={"status":"error","detail":"Provider lookup failed; no verdict inferred."}
    result.update(provider=provider,type=typ,value=value,checked_at=utcnow(),ttl_seconds=TTL[provider])
    with store.connect() as c:
        if result.get("status") in {"ok","not_found","no_data"}:
            c.execute("INSERT OR REPLACE INTO provider_cache VALUES(?,?,?)",(cachekey,time.time(),json.dumps(result)))
        c.execute("INSERT INTO lookup_history VALUES(?,?,?,?,?,?)",(provider,typ,value,utcnow(),result["status"],result.get("verdict")))
        if result["status"] in ("not_found","no_data"):
            c.execute("DELETE FROM intel WHERE type=? AND value=? AND source=?",(typ,value,provider))
        if result.get("status")=="ok":
            c.execute("INSERT OR REPLACE INTO intel VALUES(?,?,?,?,?,?)",(typ,value,provider,result["verdict"],result["detail"],utcnow()))
    return result

def integration_status():
    import importlib.util
    import shutil
    return {"tools":{x:bool(shutil.which(x)) for x in ("clamscan","clamdscan","yara","olevba","zbarimg","tesseract")},
            "python":{x:bool(importlib.util.find_spec(x)) for x in ("extract_msg","dkim","dns","sklearn","pypdf","pefile","magic","reportlab","httpx")},
            "providers":{"malwarebazaar":bool(os.environ.get("MALWAREBAZAAR_AUTH_KEY")),"virustotal":bool(os.environ.get("VT_API_KEY")),"abuseipdb":bool(os.environ.get("ABUSEIPDB_API_KEY")),"urlhaus":bool(os.environ.get("URLHAUS_AUTH_KEY")),"urlscan":bool(os.environ.get("URLSCAN_API_KEY"))},
            "network_default":"off"}
