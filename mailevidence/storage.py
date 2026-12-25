"""Local SQLite case store and immutable content-addressed evidence."""
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path
from .config import DATA_DIR
from .integrity import matches, verify_record
from .utils import hashes, utcnow, score_findings, finding

class Store:
    def __init__(self, root=DATA_DIR):
        self.root=Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.evidence=self.root/"evidence"
        self.evidence.mkdir(mode=0o700,exist_ok=True)
        self.db=self.root/"investigations.sqlite3"
        with self.connect() as c:
            c.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS cases(
              id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, original_sha256 TEXT NOT NULL,
              filename TEXT NOT NULL, created TEXT NOT NULL, subject TEXT NOT NULL, sender TEXT NOT NULL,
              score INTEGER NOT NULL, level TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
              notes TEXT NOT NULL DEFAULT '', report TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_cases_created ON cases(created);
            CREATE INDEX IF NOT EXISTS idx_cases_hash ON cases(sha256);
            CREATE TABLE IF NOT EXISTS indicators(case_id TEXT NOT NULL, type TEXT NOT NULL,value TEXT NOT NULL,
              PRIMARY KEY(case_id,type,value), FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE);
            CREATE INDEX IF NOT EXISTS idx_ioc ON indicators(type,value);
            CREATE TABLE IF NOT EXISTS intel(type TEXT NOT NULL,value TEXT NOT NULL, source TEXT NOT NULL,
              verdict TEXT NOT NULL, detail TEXT NOT NULL, updated TEXT NOT NULL, PRIMARY KEY(type,value,source));
            CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,event TEXT NOT NULL,case_id TEXT NOT NULL,created TEXT NOT NULL, detail TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS provider_cache(key TEXT PRIMARY KEY,created REAL NOT NULL,result TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS lookup_history(provider TEXT,type TEXT,value TEXT,created TEXT,status TEXT,verdict TEXT);
            CREATE INDEX IF NOT EXISTS idx_history ON lookup_history(created);
            CREATE TABLE IF NOT EXISTS provider_usage(provider TEXT NOT NULL,day TEXT NOT NULL,used INTEGER NOT NULL,PRIMARY KEY(provider,day));
            """)
        try: os.chmod(self.db,0o600)
        except OSError: pass

    @contextmanager
    def connect(self):
        """Commit successful transactions, roll back failures, always close."""
        c=sqlite3.connect(self.db,timeout=20)
        try:
            c.row_factory=sqlite3.Row
            c.execute("PRAGMA foreign_keys=ON")
            # SQLite's own context manager handles transactions, not lifetime.
            with c:
                yield c
        finally:
            c.close()

    def preserve(self,data):
        digest=hashes(data)["sha256"]
        if self.evidence.is_symlink(): raise ValueError("Invalid evidence directory")
        p=self.evidence/digest
        try:
            fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"wb") as f: f.write(data)
        except FileExistsError:
            if not matches(self.evidence,digest):
                raise ValueError("Evidence integrity check failed.")
        return digest

    def save(self, report, raw, original=None, original_name=None):
        digest=self.preserve(raw)
        orig=self.preserve(original) if original is not None else digest
        case_id=str(uuid.uuid4())
        report["id"]=case_id
        report["evidence"]={"sha256":digest,"original_sha256":orig,"original_filename":original_name or report["filename"],
                            "converted_or_extracted":orig!=digest}
        self.enrich(report)
        from .integrated5 import attach
        attach(self,report)
        with self.connect() as c:
            c.execute("INSERT INTO cases(id,sha256,original_sha256,filename,created,subject,sender,score,level,report) VALUES(?,?,?,?,?,?,?,?,?,?)",
                      (case_id,digest,orig,report["filename"],report["analyzed_at"],report["message"]["subject"],report["message"]["from"],
                       report["risk"]["score"],report["risk"]["level"],json.dumps(report,ensure_ascii=False)))
            c.executemany("INSERT OR IGNORE INTO indicators VALUES(?,?,?)",[(case_id,i["type"],i["value"]) for i in report["iocs"]])
            c.execute("INSERT INTO audit(event,case_id,created,detail) VALUES(?,?,?,?)",("ingested",case_id,utcnow(),digest))
        return report

    def enrich(self,report):
        results=[]
        with self.connect() as c:
            for i in report["iocs"]:
                for row in c.execute("SELECT * FROM intel WHERE type=? AND value=?",(i["type"],i["value"])):
                    from .intelligence import TTL
                    from datetime import datetime,timezone
                    item=dict(row)
                    item["stale"]=False
                    if item["source"] in TTL:
                        try:
                            age=(datetime.now(timezone.utc)-datetime.fromisoformat(item["updated"])).total_seconds()
                            item["stale"]=not 0<=age<TTL[item["source"]]
                        except (ValueError,TypeError):
                            item["stale"]=True
                    results.append(item)
        report["intelligence"]=results
        if any(x['verdict']=='malicious' and not x['stale'] for x in results):
            report["findings"].append(finding("intelligence_hit","intelligence","high",35,"Local intelligence match",
                  "; ".join(x["source"]+":"+x["value"] for x in results if x["verdict"]=="malicious" and not x["stale"])[:1200],
                  "Validate source, age and context before responding."))
        report["coverage"]["expired_intelligence"]=sum(x["stale"] for x in results)
        score,level=score_findings(report["findings"])
        report["risk"].update(score=score,level=level)
        from .review import assess
        report["review"]=assess(report)
        return report

    def list(self,query="",level="",limit=200):
        with self.connect() as c:
            return [dict(r) for r in c.execute("""SELECT id,filename,created,subject,sender,score,level,status,notes
                FROM cases WHERE (?='' OR level=?) AND (?='' OR subject LIKE ? OR sender LIKE ? OR filename LIKE ?)
                ORDER BY created DESC LIMIT ?""",(level,level,query,*["%"+query+"%"]*3,min(max(1,limit),500)))]

    def get(self,case_id):
        with self.connect() as c:
            row=c.execute("SELECT report,status,notes FROM cases WHERE id=?",(case_id,)).fetchone()
        if row is None: return None
        report=json.loads(row["report"])
        report.update(status=row["status"],notes=row["notes"])
        report["related_cases"]=self.related(case_id)
        from .review import assess
        report["review"]=assess(report)
        from .desk import enrich as attach_context
        return attach_context(self,report)

    def update(self,case_id,status,notes):
        if status not in {"open","investigating","resolved","false_positive"}:
            raise ValueError("Invalid status")
        with self.connect() as c:
            result=c.execute("UPDATE cases SET status=?,notes=? WHERE id=?",(status,notes[:4000],case_id))
            if not result.rowcount: return False
            c.execute("INSERT INTO audit(event,case_id,created,detail) VALUES(?,?,?,?)",("case_updated",case_id,utcnow(),status))
        return True

    def related(self,case_id):
        # Matching URL/hash is a relationship, not proof of a shared attacker.
        with self.connect() as c:
            return [dict(r) for r in c.execute("""SELECT c.id,c.subject,c.level,COUNT(*) AS shared_indicators
              FROM indicators a JOIN indicators b ON a.type=b.type AND a.value=b.value AND a.case_id<>b.case_id
              JOIN cases c ON b.case_id=c.id WHERE a.case_id=? AND a.type IN ('url','sha256')
              GROUP BY c.id ORDER BY shared_indicators DESC LIMIT 30""",(case_id,))]

    def overview(self):
        with self.connect() as c:
            levels={r["level"]:r["n"] for r in c.execute("SELECT level,COUNT(*) n FROM cases GROUP BY level")}
            return {"total":sum(levels.values()),"levels":{x:levels.get(x,0) for x in ("low","medium","high","critical")},
                    "open":c.execute("SELECT COUNT(*) FROM cases WHERE status IN ('open','investigating')").fetchone()[0],
                    "indicators":c.execute("SELECT COUNT(*) FROM (SELECT DISTINCT type,value FROM indicators)").fetchone()[0],
                    "intel_entries":c.execute("SELECT COUNT(*) FROM intel").fetchone()[0]}

    def indicators(self,query="",limit=250):
        with self.connect() as c:
            return [dict(r) for r in c.execute("""SELECT type,value,COUNT(*) AS cases FROM indicators WHERE value LIKE ?
             GROUP BY type,value ORDER BY cases DESC,type,value LIMIT ?""",("%"+query+"%",min(limit,1000)))]

    def verify(self,case_id):
        with self.connect() as db:
            row=db.execute("SELECT id,report,sha256,original_sha256 FROM cases WHERE id=?", (case_id,)).fetchone()
        return None if row is None else verify_record(self.evidence,row)

    def refresh_intel(self,case_id):
        r=self.get(case_id)
        if not r: return None
        r["findings"]=[f for f in r["findings"] if f["code"]!="intelligence_hit"]
        r.pop("v5",None)
        self.enrich(r)
        from .integrated5 import attach
        attach(self,r)
        for k in ("status","notes","related_cases","brief","timeline","decision","copies"): r.pop(k,None)
        with self.connect() as c:
            c.execute("INSERT INTO audit(event,case_id,created,detail) VALUES(?,?,?,?)",("intel_refresh",case_id,utcnow(),str(r["risk"]["score"])))
            c.execute("UPDATE cases SET report=?,score=?,level=? WHERE id=?",(json.dumps(r,ensure_ascii=False),r["risk"]["score"],r["risk"]["level"],case_id))
        return self.get(case_id)
