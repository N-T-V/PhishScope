"""Local browser interface. Bind only to loopback; not a multi-user server."""
import os
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Request, Query
from fastapi.responses import FileResponse, Response, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from .config import DATA_DIR,MAX_EMAIL,MAX_BATCH
from .storage import Store
from .service import ingest
from .engine import AnalysisError
from .intelligence import integration_status,passive_lookup
from .reports import json_report,html_report,ioc_csv,pdf_report,siem_event
from .ai import summarize
from .utils import defang
import json

STATIC=Path(__file__).resolve().parent/"static"
def create_app(root=DATA_DIR):
    app=FastAPI(title="MailEvidence",version="5.0.0rc1",docs_url="/docs",redoc_url=None)
    store=Store(root)
    app.state.store=store
    @app.middleware("http")
    async def guard(request:Request,call_next):
        # Restrict DNS rebinding and foreign-origin requests to the local UI.
        host=request.headers.get("host","").lower()
        hostname=host.split(":")[0] if not host.startswith("[") else host.split("]")[0]+"]"
        if hostname not in {"localhost","127.0.0.1","[::1]","testserver"}:
            return JSONResponse({"detail":"Local host only"},status_code=403)
        origin=request.headers.get("origin")
        if origin and origin not in {f"http://{host}",f"https://{host}"}:
            return JSONResponse({"detail":"Cross-origin request rejected"},status_code=403)
        if request.headers.get("sec-fetch-site")=="cross-site":
            return JSONResponse({"detail":"Cross-site request rejected"},status_code=403)
        length=request.headers.get("content-length")
        if request.method in {"POST","PUT","PATCH"} and request.url.path.rstrip("/")!="/api/analyze":
            if length is None or "transfer-encoding" in request.headers:
                return JSONResponse({"detail":"Content-Length required"},status_code=411)
            if not length.isascii() or not length.isdecimal() or len(length)>8 or int(length)>131072:
                return JSONResponse({"detail":"Invalid or oversized request"},status_code=413)
        if request.url.path.rstrip("/")=="/api/analyze":
            if length is None:
                return JSONResponse({"detail":"Content-Length required"},status_code=411)
            try:
                if int(length)>MAX_EMAIL+1024*1024 or int(length)<0:
                    return JSONResponse({"detail":"Upload exceeds 16 MiB batch limit"},status_code=413)
            except ValueError: return JSONResponse({"detail":"Invalid Content-Length"},status_code=400)
        response=await call_next(request)
        if not request.url.path.startswith(("/docs","/openapi.json")):
            response.headers["Content-Security-Policy"]="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; connect-src 'self'"
        response.headers["X-Content-Type-Options"]="nosniff"
        response.headers["Referrer-Policy"]="no-referrer"
        response.headers["Cache-Control"]="no-store"
        response.headers["X-Frame-Options"]="DENY"
        return response

    app.mount("/static",StaticFiles(directory=STATIC),name="static")
    @app.get("/",include_in_schema=False)
    def index(): return FileResponse(STATIC/"index.html")
    @app.get("/favicon.ico",include_in_schema=False)
    def icon(): return FileResponse(STATIC/"mark.svg",media_type="image/svg+xml")
    @app.get("/api/overview")
    def overview(): return store.overview()
    @app.get("/api/status")
    def integrations(): return integration_status()
    @app.get("/api/cases")
    def cases(q:str="",level:str=""): return store.list(q[:200],level)
    @app.get("/api/cases/{case_id}")
    def case(case_id:str):
        result=store.get(case_id)
        if not result: raise HTTPException(404,"Case not found")
        return result
    @app.post("/api/cases/{case_id}/preview5")
    def preview5(case_id:str):
        r=store.get(case_id)
        if not r:raise HTTPException(404,"Case not found")
        from .v5 import check
        return check(r)
    import asyncio
    slots=asyncio.Semaphore(1)
    @app.get("/api/training-summary")
    def training_summary():
        from .lab import extract
        stats={}
        try:
            extract(store.root,stats)
        except (ValueError,TypeError,KeyError,AttributeError,RecursionError):
            raise HTTPException(409,"Check case integrity before evaluating training data.")
        return stats

    def replay(key,deep):
        import hashlib
        from .integrity import verify_record
        with store.connect() as db:
            row=db.execute("SELECT id,sha256,original_sha256,report FROM cases WHERE id=?",(key,)).fetchone()
        if row is None: raise HTTPException(404,"Case not found")
        if not all(verify_record(store.evidence,row).values()):
            raise HTTPException(409,"Evidence verification failed. No new case created.")
        if row["sha256"]!=row["original_sha256"]:
            raise HTTPException(409,"Converted or extracted message. Re-import the original container instead.")
        try:
            with (store.evidence/row["sha256"]).open("rb") as f:
                raw=f.read(MAX_EMAIL+1)
        except OSError:
            raise HTTPException(409,"Cannot read the preserved message.")
        if len(raw)>MAX_EMAIL or hashlib.sha256(raw).hexdigest()!=row["sha256"]:
            raise HTTPException(409,"Evidence changed or exceeded size limit.")
        class Linked:
            root=store.root
            def save(self,report,*args,**kwargs):
                report["reanalysis_of"]=key
                return store.save(report,*args,**kwargs)
        try:
            report=ingest(Linked(),raw,"reanalysis.eml",deep=deep)[0]
        except (AnalysisError,ValueError):
            raise HTTPException(422,"Could not analyze the preserved message.")
        return {"id":report["id"],"source":key}

    @app.post("/api/cases/{key}/reanalyze")
    async def reanalyze(key:str,deep:bool=False):
        async with slots:
            return await run_in_threadpool(replay,key,deep)

    @app.post("/api/analyze")
    async def upload(files:list[UploadFile]=File(...),deep:bool=Form(False)):
        if not files or len(files)>MAX_BATCH:
            raise HTTPException(400,f"Upload one to {MAX_BATCH} files.")
        result=[]; errors=[]; total=0
        for file in files:
            try:
                data=await file.read(MAX_EMAIL+1)
                total+=len(data)
                if total>MAX_EMAIL: raise AnalysisError("Total batch exceeds 16 MiB.")
                async with slots:
                    reports=await run_in_threadpool(ingest,store,data,file.filename or "message.eml",deep)
                result.extend(reports)
            except (AnalysisError,ValueError) as exc:
                errors.append({"filename":file.filename,"error":str(exc)[:300]})
            except Exception:
                errors.append({"filename":file.filename,"error":"Analysis failed; file was not opened or executed."})
            finally: await file.close()
        return {"cases":[{"id":r["id"],"subject":r["message"]["subject"],"level":r["risk"]["level"]} for r in result],"errors":errors}
    class CaseUpdate(BaseModel):
        status:str
        notes:str=Field(default="",max_length=4000)
    @app.patch("/api/cases/{case_id}")
    def update(case_id:str,body:CaseUpdate):
        try:
            if not store.update(case_id,body.status,body.notes): raise HTTPException(404,"Case not found")
        except ValueError as exc: raise HTTPException(400,str(exc))
        return store.get(case_id)
    @app.get("/api/cases/{case_id}/verify")
    def verify(case_id:str):
        result=store.verify(case_id)
        if result is None: raise HTTPException(404,"Case not found")
        return result
    @app.post("/api/cases/{case_id}/refresh-intel")
    def refresh_intel(case_id:str):
        result=store.refresh_intel(case_id)
        if not result: raise HTTPException(404,"Case not found")
        return result
    @app.get("/api/indicators")
    def indicators(q:str=""):
        return [{**i,"display":defang(i["value"]) if i["type"] in {"url","domain","ip","email"} else i["value"]} for i in store.indicators(q[:200])]
    @app.get("/api/cases/{case_id}/export/{fmt}")
    def export(case_id:str,fmt:str):
        r=store.get(case_id)
        if not r: raise HTTPException(404,"Case not found")
        exporters={"json":(json_report,"application/json"),"html":(html_report,"text/html"),"csv":(ioc_csv,"text/csv"),"pdf":(pdf_report,"application/pdf"),
                   "jsonl":(lambda x:(json.dumps(siem_event(x))+"\n").encode(),"application/x-ndjson")}
        if fmt not in exporters: raise HTTPException(400,"Unknown export type")
        fn,mime=exporters[fmt]
        try: b=fn(r)
        except ImportError: raise HTTPException(503,"Install optional PDF dependency.")
        return Response(b,media_type=mime,headers={"Content-Disposition":f'attachment; filename="mailevidence-{case_id}.{fmt}"'})
    class Lookup(BaseModel):
        provider:str
        type:str
        value:str=Field(max_length=4096)
        consent:bool=False
    @app.post("/api/lookup")
    def lookup(body:Lookup):
        try: return passive_lookup(store,body.provider,body.type,body.value,body.consent)
        except ValueError as e: raise HTTPException(400,str(e))
    class AIRequest(BaseModel):
        question:str=Field(default="Summarize this case and prioritize review actions",max_length=600)
        model:str=Field(default="qwen2.5:3b",max_length=100)
    @app.post("/api/cases/{case_id}/ai")
    def ai(case_id:str,body:AIRequest):
        r=store.get(case_id)
        if not r: raise HTTPException(404,"Case not found")
        try: return summarize(r,body.model,body.question)
        except ValueError as e: raise HTTPException(400,str(e))
    @app.get("/api/review")
    def review():
        from .review import queue
        return queue(store)

    @app.get("/api/workspace")
    def workspace():
        from .intelligence import TTL
        from .utils import utcnow,defang
        with store.connect() as c:
            used=dict(c.execute("SELECT provider,used FROM provider_usage WHERE day=?",(utcnow()[:10],)).fetchall())
            groups=[dict(x) for x in c.execute("""SELECT i.type,i.value,count(*) AS cases,count(DISTINCT c.sha256) AS messages,max(c.score) AS peak,max(c.created) AS latest
              FROM indicators i JOIN cases c ON i.case_id=c.id WHERE i.type IN ('url','sha256','domain')
              GROUP BY i.type,i.value HAVING count(*)>1 ORDER BY peak DESC,cases DESC LIMIT 80""")]
            for x in groups:
                x["display"]=defang(x["value"])
                x["ids"]=[r[0] for r in c.execute("SELECT case_id FROM indicators WHERE type=? AND value=? LIMIT 20",(x["type"],x.pop("value")))]
            log=[dict(r) for r in c.execute("SELECT event,case_id,created FROM audit ORDER BY id DESC LIMIT 30")]
            history=[dict(r) for r in c.execute("SELECT provider,type,created,status,verdict FROM lookup_history ORDER BY rowid DESC LIMIT 20")]
        return {"usage":[{"provider":k,"hours":v//3600,"used":used.get(k,0),"limit":50} for k,v in TTL.items()],
                "groups":groups,"audit":log,"history":history}
    from .desk import register
    register(app,store)
    from .second_check import dashboard
    app.get("/api/second-check")(dashboard)
    return app

def app():
    return create_app()
