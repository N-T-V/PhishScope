"""Read-only analyst guidance. Never modifies weights, scores or case status."""
import re
import hashlib
from pathlib import Path

SIGNALS = [
    ("account",r"\b(?:account|password|reset|login|log in|sign in|verify|verification|security)\b"),
    ("delivery",r"\b(?:parcel|delivery|tracking|order|package|shipping)\b"),
    ("payment",r"\b(?:payment|invoice|refund|billing|bank|transfer|credit card)\b"),
    ("job",r"\b(?:vacancy|job|interview|hiring|recruiter|offer letter)\b"),
    ("link",r"(?:https?://|www\.)"),
]
def assess(r):
    c=r.get("classifier") or {}
    score=r["risk"]["score"]
    text=r["message"].get("body_excerpt","")
    tags={k for k,p in SIGNALS if re.search(p,text,re.I)}
    if r.get("links"): tags.add("link")
    tips=[]
    if {"delivery","account"}<=tags:
        tips.append("Account and delivery terms overlap. Match the order in the official app and check the sender separately.")
    if {"account","link"}<=tags:
        tips.append("Account language and a link occur together. Compare the destination with the known service domain.")
    if {"job","payment"}<=tags:
        tips.append("Recruitment and payment terms coincide. Verify the employer and any fee request independently.")
    if "payment" in tags and re.search(r"\b(?:new|change|updated?|payroll|redirect)\b",text,re.I):
        tips.append("Check for changed payment instructions through a previously verified contact.")
    if "delivery" in tags and not "account" in tags:
        tips.append("Check the shipment against a known order before acting.")
    svm=str(c.get("model","")).startswith("Linear SVM") and isinstance(c.get("margin"),(int,float))
    positive=svm and c.get("prediction")=="Phishing / spam / scam pattern"
    conflict=svm and positive!=(score>=25)
    close=svm and abs(c["margin"])<=0.5
    reasons=[]
    checks=set((r.get("html_indicators") or {}).get("supplementary_checks",[]))
    if "alternate_link_label" in checks:
        tips.append("Compare the visible host with the destination. A tracking redirect may explain the difference.")
    if "pressured_action" in checks:
        tips.append("Review the account request through a trusted app or bookmark.")
    if checks & {"secret_solicitation","gift_code_request","payroll_destination","auto_redirect","unusual_target","content_partial"} or {"alternate_link_label","pressured_action"}<=checks:
        reasons.append("Additional message evidence requires review")
    if score>=50: reasons.append("High rule score")
    if conflict: reasons.append("Rules and SVM differ at the 25-point review cutoff")
    if close: reasons.append("SVM margin within ±0.50 of the boundary")
    if r.get("coverage",{}).get("scan_gaps"): reasons.append("Incomplete scanner coverage")
    if not svm and c and "phishing_score" not in c: reasons.append("Classifier unavailable")
    s=r.get("sections",{})
    if s.get("section_disagreement"): reasons.append("Body sections and excerpt differ")
    if s.get("model_disagreement"): reasons.append("Primary and combined SVM differ")
    if s.get("primary_gap") or r.get("coverage",{}).get("section_input_limited"):
        reasons.append("Section coverage limited")
    if set(s.get("advice",{}))-{"notification"}:
        reasons.append("Context requires verification")
    from .second_check import assess_extra
    extra=assess_extra(r)
    if extra["extra"]: reasons.append("Second check requests manual review")
    if not reasons and score>=25: reasons.append("Medium rule score")
    v=r.get("v5") or {}
    status=v.get("verdict")
    if status=="Priority review" and score<50:reasons.append("V5 priority finding")
    if v.get("model_flag"):reasons.append("V5 classifier flag")
    if v.get("history_match"):reasons.append("V5 historical match")
    if status=="Manual review" and not reasons:reasons.append("V5 recommends review")
    if status=="Inconclusive":reasons.append("V5 incomplete")
    return dict(v5_status=status,v5_flag=bool(v.get("model_flag")),second_check=extra,route="Priority review" if score>=50 or status=="Priority review" else "Manual review" if reasons else "Standard triage",
                reasons=reasons,checks=tips,signals=sorted(tags),conflict=conflict,near_boundary=close,
                svm=svm,score=score,section_conflict=s.get("section_disagreement",False),
                model_conflict=s.get("model_disagreement",False))

def health(root):
    from .service import SVM_HASH
    import importlib.util
    model=Path(root)/"advisory-svm.bin"
    if (Path(root)/"classifier.json").is_file(): return "Legacy classifier takes precedence"
    if not model.is_file(): return "No SVM installed"
    try:
        with model.open("rb") as f:
            if hashlib.sha256(f.read(1048585)).hexdigest()!=SVM_HASH:
                return "SVM integrity mismatch"
    except OSError: return "SVM unreadable"
    if not importlib.util.find_spec("sklearn"): return "scikit-learn missing"
    return "Verified SVM · "+SVM_HASH[:12]

def queue(store):
    import json
    rows=[]
    unreadable=0
    with store.connect() as db:
        for record in db.execute("""SELECT id,subject,status,report,sha256 FROM cases
          WHERE status IN ('open','investigating') ORDER BY created DESC LIMIT 500"""):
            try:
                r=json.loads(record["report"])
                a=assess(r)
                if type(a["score"]) is not int or not 0 <= a["score"] <= 100:
                    raise ValueError("Invalid score")
            except (ValueError,KeyError,AttributeError,TypeError,RecursionError):
                unreadable+=1
                continue
            rows.append(dict(digest=record["sha256"],id=record["id"],subject=record["subject"],status=record["status"],
                             prediction=(r.get("classifier") or {}).get("prediction"),**a))
    order={"Priority review":0,"Manual review":1,"Standard triage":2}
    rows.sort(key=lambda x:(order[x["route"]],-x["score"]))
    groups={}
    for row in rows:
        signature=(row.pop("digest"),row["v5_status"],row["route"],row["score"],tuple(row["reasons"]),row["prediction"],row["second_check"]["state"])
        groups.setdefault(signature,[]).append(row["id"])
        row["group"]=groups[signature]
    for row in rows:
        row["representative"]=row["group"][0]
        row["copies"]=len(row.pop("group"))
    from .sections import secondary_health
    return {"unreadable":unreadable,"rows":rows,"model":health(store.root),"secondary":secondary_health()}
