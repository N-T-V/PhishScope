"""Append-only analyst decisions in the existing audit table."""
import json
import re
from collections import Counter
from typing import Literal
from fastapi import HTTPException
from pydantic import BaseModel
from .utils import utcnow

class Decision(BaseModel):
    label: Literal["unreviewed","legitimate","phishing","uncertain"]
    tags: str = ""

class Bulk(BaseModel):
    ids: list[str]
    status: Literal["open","investigating","resolved","false_positive"]

def current(db, key):
    row = db.execute("SELECT detail FROM audit WHERE case_id=? AND event='decision' ORDER BY id DESC LIMIT 1",(key,)).fetchone()
    return json.loads(row[0]) if row else {"label":"unreviewed","tags":[]}

def enrich(store, report):
    key=report["id"]
    with store.connect() as db:
        report["decision"]=current(db,key)
        report["timeline"]=[dict(r) for r in db.execute(
            "SELECT created,event,detail FROM audit WHERE case_id=? ORDER BY id DESC LIMIT 50",(key,))]
        report["copies"]=[r[0] for r in db.execute(
            "SELECT id FROM cases WHERE sha256=(SELECT sha256 FROM cases WHERE id=?) AND id<>? ORDER BY created DESC LIMIT 50",(key,key))]
    ranked=sorted(report["findings"],key=lambda f:-f.get("contribution",f["points"]))
    lead=next((f for f in ranked if f.get("contribution",f["points"])>0),None)
    report["brief"]=[
        report["review"]["route"]+" · "+str(report["risk"]["score"])+"/100",
        "Leading finding — "+lead["title"] if lead else "No scored finding. Check coverage and sender identity.",
        lead["recommendation"] if lead else "Verify unexpected requests independently.",
        "Incomplete scan coverage" if report["coverage"].get("scan_gaps") else "Analysis mode — "+report["coverage"]["mode"]]
    return report

def register(app,store):
    @app.put("/api/cases/{key}/decision")
    def decide(key:str,body:Decision):
        tags=list(dict.fromkeys(t.strip().lower() for t in body.tags.split(",") if t.strip()))
        if len(body.tags)>320 or len(tags)>8 or any(not re.fullmatch(r"[a-z0-9][a-z0-9 _-]{0,31}",t) for t in tags):
            raise HTTPException(400,"Use up to eight short tags with letters, numbers, spaces, underscores or hyphens.")
        with store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM cases WHERE id=?",(key,)).fetchone():
                raise HTTPException(404,"Unknown case")
            detail={"label":body.label,"tags":tags}
            db.execute("INSERT INTO audit(event,case_id,created,detail) VALUES('decision',?,?,?)",(key,utcnow(),json.dumps(detail)))
        return detail

    @app.post("/api/bulk-status")
    def bulk(body:Bulk):
        if not 1<=len(body.ids)<=50 or len(set(body.ids))!=len(body.ids):
            raise HTTPException(400,"Select 1 to 50 distinct cases.")
        with store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for key in body.ids:
                if db.execute("UPDATE cases SET status=? WHERE id=?",(body.status,key)).rowcount!=1:
                    raise HTTPException(404,"Selection changed. No updates saved.")
                db.execute("INSERT INTO audit(event,case_id,created,detail) VALUES('case_updated',?,?,?)",(key,utcnow(),body.status))
        return {"updated":len(body.ids)}

    @app.get("/api/desk")
    def desk():
        from .review import health
        from .sections import secondary_health
        with store.connect() as db:
            counts=Counter()
            tags=Counter()
            db.execute("BEGIN")
            for r in db.execute("""WITH latest AS (
                SELECT case_id,max(id) AS last_id FROM audit WHERE event='decision' GROUP BY case_id)
                SELECT a.detail FROM cases c LEFT JOIN latest l ON c.id=l.case_id
                LEFT JOIN audit a ON a.id=l.last_id"""):
                if r[0] is None:
                    counts["unreviewed"]+=1
                    continue
                item=json.loads(r[0])
                counts[item["label"]]+=1
                tags.update(item["tags"])
            days=[dict(r) for r in db.execute("""SELECT substr(created,1,10) AS day,count(*) AS total,
              sum(score>=50) AS priority FROM cases GROUP BY day ORDER BY day DESC LIMIT 7""")]
            copies=db.execute("SELECT count(*)-count(distinct sha256) FROM cases").fetchone()[0]
        return dict(labels=counts,tags=tags.most_common(20),days=days[::-1],duplicates=copies,
                    primary=health(store.root),secondary=secondary_health())
