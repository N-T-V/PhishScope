"""Bounded section sampling and independent, advisory context checks."""
import hashlib
import os
import re
import unicodedata
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl
from .config import MAX_TEXT

CANDIDATE_HASH="c94ef362ce33663e0d68ea215636d0d6db28b8ff5633c6dd629919e6cd37144c"
DEFAULT_CANDIDATE=Path.home()/"MailEvidence-Datasets"/"evaluation"/"private-candidate-51c2tj31.bin"
HISTORY=re.compile(r"(?im)^[ \t]*(?:>{1,4}[ \t]|-{2,}\s*(?:original message|forwarded message)|begin forwarded message:|on [^\n]{1,250} wrote:[ \t]*$)")

def candidate_path():
    setting=os.environ.get("MAILEVIDENCE_SECONDARY","")
    if setting.lower()=="off":return None
    return Path(setting).expanduser() if setting else DEFAULT_CANDIDATE

def weights(path):
    import numpy as np
    if path.is_symlink() or not path.is_file():raise ValueError("No regular model file")
    with path.open("rb") as f:data=f.read(393219*8+1)
    if len(data)!=393219*8 or hashlib.sha256(data).hexdigest()!=CANDIDATE_HASH:
        raise ValueError("Candidate integrity mismatch")
    return np.frombuffer(data,dtype="<f8")

def secondary_health():
    p=candidate_path()
    if p is None:return "Disabled"
    try:
        if not p.exists():return "Not installed"
        weights(p)
        return "Verified combined SVM · "+CANDIDATE_HASH[:12]
    except Exception:return "Unavailable or invalid"

def normalize(text):
    return " ".join(unicodedata.normalize("NFKC",text).casefold().split())

def sample(parts,subject):
    yield "Subject",subject,False
    for name,raw in parts:
        match=HISTORY.search(raw)
        segments=[(name,raw,False)] if not match else [
            (name,raw[:match.start()],False),(name+" · quoted",raw[match.start():],True)]
        for label,text,quoted in segments:
            words=normalize(text).split()
            n=len(words)
            if n<=150:
                yield label," ".join(words),quoted
            else:
                yield label+" · opening"," ".join(words[:150]),quoted
                if n>300:
                    mid=(n-150)//2
                    yield label+" · middle"," ".join(words[mid:mid+150]),quoted
                yield label+" · ending"," ".join(words[-150:])[-6000:],quoted

def secondary(texts,path):
    from sklearn.feature_extraction.text import HashingVectorizer
    from sklearn.preprocessing import normalize as unit
    from scipy.sparse import hstack
    import numpy as np
    w=weights(path)
    word=HashingVectorizer(n_features=2**17,alternate_sign=False,lowercase=False,ngram_range=(1,2))
    char=HashingVectorizer(n_features=2**18,alternate_sign=False,lowercase=False,analyzer="char_wb",ngram_range=(3,5))
    mat=unit(hstack((word.transform(texts),char.transform(texts)),format="csr"))
    scores=mat@w[1:-2]+w[0]
    if not np.isfinite(scores).all():raise ValueError("Invalid model score")
    return [float(s) if mat.indptr[i]!=mat.indptr[i+1] else None for i,s in enumerate(scores)]

def advice(report,parts):
    notes={}
    def flag(code,reason):notes.setdefault(code,reason)
    message=report["message"]
    sender=message.get("from","").rpartition("@")[2].casefold().strip(".")
    display=message.get("display_name","").casefold()
    from .engine import KNOWN_BRANDS
    for brand in sorted(KNOWN_BRANDS):
        if sender and re.search(r"\b"+re.escape(brand.split(".")[0])+r"\b",display) and sender!=brand and not sender.endswith("."+brand):
            flag("brand","Display name mentions a brand outside its usual domain. Verify any authorized mailing service.")
    for link in report["links"]:
        try:
            for key,val in parse_qsl(urlsplit(link["url"]).query,max_num_fields=80):
                if key.lower() in {"url","next","redirect","redirect_uri","target","return","continue"}:
                    nested=urlsplit(val)
                    if nested.hostname and nested.hostname.casefold()!=link["domain"].casefold():
                        flag("redirect","A link parameter names a second host. Check both domains without following the redirect.")
        except ValueError:continue
    for name,raw in parts:
        current=normalize(HISTORY.split(raw,1)[0])
        for block in re.split(r"[.!?]\s+",current):
            if not block:continue
            def has(pattern):return re.search(r"\b(?:"+pattern+r")\b",block)
            if has("payroll|bank|beneficiary|wire|iban|routing|invoice") and has("replace|switch|updated?|change|new|redirect") and has("account|details|instructions|payroll|iban|routing"):
                flag("bank_change","Possible payment redirection. Call the known payee before changing bank or payroll details.")
            if has("ceo|director|president|manager|executive") and has("confidential|secret|discreet|urgently") and has("gift cards?|wire|transfer|payment"):
                flag("executive","Executive role, pressure and money request coincide. Confirm through a separate channel.")
            if has("job|interview|recruiter|hiring|vacancy|offer letter") and has("deposit|fees?|pay upfront|purchase equipment|processing charge"):
                flag("job_fee","Hiring language and an upfront cost coincide. Verify the employer and fee independently.")
            if has("otp|one.time (?:passcode|password)|security code|verification code") and has("send|share|reply|forward") and not has("never|do not|don't|must not"):
                flag("code_request","Possible request to share a verification code. Check the original wording and do not send a code.")
            if has("receipt|order|shipment|package|password|payment") and has("received|confirmed|processed|delivered|shipped|successfully|completed"):
                flag("notification","Possible routine confirmation. Match the event against your own records. This does not verify the sender.")
    return notes

def analyze_sections(report,parts,primary):
    notes=advice(report,parts)
    output={"advice":notes,"rows":[],"model_disagreement":False,"section_disagreement":False,
            "secondary":"Not compared","primary_gap":False}
    if not primary:return output
    samples=[("Original excerpt",report["message"]["body_excerpt"],False)]
    samples.extend(sample(parts,report["message"]["subject"]))
    samples=[(label,normalize(t)[:6000],q) for label,t,q in samples if t.strip()]
    cache={}
    for label,t,q in samples:
        if t not in cache:
            cache[t]=primary(t)
        result=cache[t]
        pos=result.get("prediction")=="Phishing / spam / scam pattern" if "margin" in result else None
        output["rows"].append(dict(section=label,quoted=q,primary=pos,margin=result.get("margin"),secondary=None))
    original=report.get("classifier",{}).get("prediction")
    if original:
        base=original=="Phishing / spam / scam pattern"
        output["section_disagreement"]=any(row["primary"]!=base for row in output["rows"]
            if row["section"] not in ("Original excerpt","Subject") and row["primary"] is not None and not row["quoted"])
    p=candidate_path()
    if p is None:output["secondary"]="Disabled"
    elif samples:
        try:
            if not p.exists():
                output["secondary"]="Not installed"
                return output
            scores=secondary([t for _,t,_ in samples],p)
            for row,m in zip(output["rows"],scores):
                if m is not None:
                    row.update(secondary=m>0,secondary_margin=round(m,5))
                    if row["primary"] is not None and row["primary"]!=row["secondary"] and not row["quoted"] and row["section"]!="Subject":
                        output["model_disagreement"]=True
            output["secondary"]="Verified combined SVM · "+CANDIDATE_HASH[:12]
        except Exception:output["secondary"]="Unavailable or invalid"
    return output

def summary(r):
    s=r.get("sections")
    if not s:return []
    lines=["Combined model · "+s["secondary"]]
    if s.get("primary_gap"):lines.append("Section scoring unavailable.")
    for k,v in s["advice"].items():lines.append("["+k+"] "+v)
    def label(x):return "unscored" if x is None else "suspicious" if x else "legitimate pattern"
    for row in s["rows"]:
        lines.append(row["section"]+" | Primary "+label(row["primary"])+" | Combined "+label(row["secondary"]))
    return lines
