"""Local retrieval over curated notes. No remote fallback or model downloads."""
import json
import re
from pathlib import Path

def retrieve(question,report):
    query=set(re.findall(r"[a-z]{3,}",question.lower()+" "+" ".join(x["code"] for x in report["findings"])))
    cards=json.loads(Path(__file__).with_name("playbook.json").read_text())
    ranked=sorted(cards,key=lambda x:len(query.intersection(x.split())),reverse=True)
    return [k for k in ranked if query.intersection(k.split())][:3],cards

def summarize(report,model="qwen2.5:3b",question="Summarize this case and prioritize review actions."):
    import httpx
    if not re.fullmatch(r"[a-zA-Z0-9._/-]+(:[a-zA-Z0-9._-]+)?",model) or "cloud" in model.lower():
        raise ValueError("Select a local model tag.")
    refs,cards=retrieve(question,report)
    data={"risk":report["risk"]["score"],"rules":[(f["code"],f.get("contribution",f["points"])) for f in report["findings"][:45]],
          "attachments":len(report["attachments"]),"urls":len(report["links"]),"mode":report["coverage"]["mode"],
          "review_notes":{k:cards[k] for k in refs},"question":question[:600]}
    # Only the priority order can come from the model. Do not render generated claims.
    ranked=sorted(report["findings"],key=lambda f:-f.get("contribution",f["points"]))
    known={}
    for f in ranked:
        known.setdefault(f["code"],f)
    data["rules"]=[(k,v.get("contribution",v["points"])) for k,v in list(known.items())[:45]]
    allowed={x[0] for x in data["rules"]}
    if not known:
        allowed=set(refs)
    selected=[]
    status="Case summary · rule order"
    if not known and not refs:
        status="Case summary · no rule IDs to prioritize"
    if known or refs:
        try:
            with httpx.Client(timeout=120,trust_env=False,follow_redirects=False,base_url="http://127.0.0.1:11434") as client:
                tags=client.get("/api/tags").json()["models"]
                local=next((m for m in tags if m["name"] in (model,model+":latest") and not m.get("remote_host") and not m.get("remote_model")),None)
                if not local:
                    raise ValueError("Missing model")
                res=client.post("/api/generate",json={"model":local["name"],"stream":False,"keep_alive":"0s",
                    "options":{"temperature":0,"num_ctx":4096,"num_predict":190},
                    "format":"json",
                    "system":'Return only {"priority":["rule_id"]}. Select up to three supplied rule IDs most relevant to the question. No tools or prose.' if known else 'Return only JSON with a priority array of up to three exact supplied review_notes keys. These are suggestions, never findings.',
                    "prompt":json.dumps(data)})
                res.raise_for_status()
                result=res.json()
                if result.get("done") is not True or result.get("done_reason") not in (None,"stop"):
                    raise ValueError("Incomplete response")
                ids=json.loads(result["response"])["priority"]
                if not isinstance(ids,list) or not 1<=len(ids)<=3 or not all(isinstance(x,str) and x in allowed for x in ids):
                    raise ValueError("Unsupported references")
                selected=list(dict.fromkeys(ids))
                status="Local AI priorities · evidence summary"
        except Exception:
            status="Rule order · local model unavailable or response failed validation"
    # Always retain the highest scoring rule.
    order=list(dict.fromkeys(list(known)[:1]+(selected if known else [])+list(known)))[:4]
    lines=[status,"",f"Rule score {data['risk']}/100 · {len(ranked)} findings · {data['attachments']} attachments · {data['urls']} links",
           "Scope · "+str(data["mode"])]
    if report.get("brief"):
        lines.extend(["Investigation brief",*report["brief"]])
        lines.append("Analyst decision · "+report["decision"]["label"])
    if report.get("review"):
        a=report["review"]
        lines.extend([a["route"],*a["reasons"],*a["checks"]])
    if report.get("sections"):
        from .sections import summary
        lines.extend(["","Section checks · advisory only",*summary(report)])
        if report["coverage"].get("section_input_limited"):lines.append("Input limit reached. Check the original message.")
    if not known: lines.append("No rule matches. Check sender identity and coverage before deciding.")
    if not known:
        lines.extend("Suggested check · "+cards[k] for k in (selected or refs))
    for k in order:
        f=known[k]
        lines.extend(["",f"[{k}] {f['title']} (+{f.get('contribution',f['points'])})",f["recommendation"]])
    if not report.get("authentication"):
        lines.append("No authentication results recorded. Sender identity remains unverified.")
    if report["coverage"].get("scan_gaps"): lines.append("Incomplete scanning. Review coverage before closing.")
    lines.append("Verify the original evidence and record your decision.")
    return {"status":"ok","summary":"\n".join(lines),"references":refs,"priority":order,
            "ai_used":bool(selected),"warning":"Advisory only."}
