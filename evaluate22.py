"""Optional local evaluation using the cached synthetic sample. Does not write cases."""
import sys, json, hashlib, re, unicodedata, tempfile, os
from pathlib import Path
from collections import defaultdict, Counter
from email.message import EmailMessage

ROOT=Path.home()/"MailEvidence-Datasets"
EXPECTED="dc250e150b2e7e245cfb40255357fe532165118c3a2690be2e31b04c6cda6356"
MASK=re.compile(r"https?://\S+|www\.\S+|(?<![^\s@])[^\s@]+@[^\s@]+|\d+")

def normalize(text):
    return " ".join(unicodedata.normalize("NFKC",text).casefold().split())

def cached(folder):
    groups=defaultdict(list)
    for split,n in (("train",4316),("validation",478)):
        off=0
        while off<n:
            p=folder/f"{split}-{off}.json"
            if not p.is_file(): raise SystemExit("Missing cached page "+p.name)
            data=json.loads(p.read_bytes())
            if data["num_rows_total"]!=n or not data["rows"]: raise SystemExit("Incomplete cache")
            for item in data["rows"]:
                if item["row_idx"]!=off or item.get("truncated_cells"): raise SystemExit("Invalid cache page")
                off+=1
                r=item["row"]
                if r["modality"]!="email" or r["language"]!="en":continue
                t=normalize(r["text"])[:6000]
                if t:groups[MASK.sub(" ",t)].append((split,t,r["label"],r["stratum"],r["text"]))
    rows=[g[0] for g in groups.values() if len({r[2] for r in g})==1]
    h=hashlib.sha256(json.dumps([row[:4] for row in rows]).encode()).hexdigest()
    if len(rows)!=920 or h!=EXPECTED:raise SystemExit("Audit sample differs. Stopped.")
    return rows

from mailevidence.config import DATA_DIR
from mailevidence.service import ingest
from mailevidence.review import assess

class Preview:
    root=DATA_DIR
    def save(self,report,*args,**kwargs):
        return report

def evaluate(rows):
    totals=Counter()
    for i,(_,_,y,_,text) in enumerate(rows,1):
        msg=EmailMessage()
        msg["From"]="sender@example.org"
        msg["To"]="recipient@example.org"
        msg["Message-ID"]="<test@example.org>"
        msg["Date"]="Tue, 01 Dec 2026 10:00:00 +0000"
        msg.set_content(text)
        r=ingest(Preview(),msg.as_bytes(),"test.eml")[0]
        if "margin" not in r.get("classifier",{}) or r["sections"]["primary_gap"]:
            raise SystemExit(f"Incomplete model coverage at row {i}")
        pred=int(r["classifier"]["prediction"]=="Phishing / spam / scam pattern")
        label=("tn","fp","fn","tp")[2*y+pred]
        totals[label]+=1
        now=assess(r)
        old=assess({k:v for k,v in r.items() if k!="sections"})
        totals["old_review"]+=int(old["route"]!="Standard triage")
        totals["review"]+=int(now["route"]!="Standard triage")
        totals["model_differences"]+=int(now["model_conflict"])
        totals["section_differences"]+=int(now["section_conflict"])
        totals["secondary_available"]+=int(any(x["secondary"] is not None for x in r["sections"]["rows"]))
        if now["route"]!="Standard triage" and old["route"]=="Standard triage":
            totals["additional_review_"+label]+=1
        if i%200==0:print("Scored",i,flush=True)
    return totals

if __name__=="__main__":
    os.umask(0o077)
    result=evaluate(cached(ROOT/"raw"/"tamarillo-audit-v1"))
    if [result[x] for x in ("tn","fp","fn","tp")]!=[188,264,90,378]:
        raise SystemExit("Parsed baseline changed. Review before interpreting workload.")
    folder=ROOT/"evaluation"
    folder.mkdir(exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w",dir=folder,prefix="review22-",suffix=".json",delete=False) as f:
        json.dump(dict(counts=result,scope="920 cached synthetic messages with neutral headers, no intelligence. Additional reviews are not corrected predictions."),f,indent=2)
    print(dict(result))
    print("Aggregate workload report",f.name)
