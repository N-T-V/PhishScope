import argparse
import json
import sys
import time
from pathlib import Path
from .config import DATA_DIR,MAX_EMAIL
from .storage import Store
from .service import ingest
from .intelligence import import_csv,passive_lookup,integration_status
from .reports import json_report,html_report,ioc_csv,pdf_report,siem_event

def emit(obj): print(json.dumps(obj,ensure_ascii=False,indent=2))
def main():
    p=argparse.ArgumentParser(prog="mailevidence",description="Local-first email security workbench")
    p.add_argument("--data-dir",type=Path,default=DATA_DIR)
    sub=p.add_subparsers(dest="cmd",required=True)
    a=sub.add_parser("serve"); a.add_argument("--port",type=int,default=8765)
    a=sub.add_parser("analyze"); a.add_argument("files",nargs="+",type=Path); a.add_argument("--deep",action="store_true")
    a.add_argument("--trusted-authserv",action="append",default=[]); a.add_argument("--verify-dkim",action="store_true")
    a=sub.add_parser("cases"); a.add_argument("--search",default="")
    a=sub.add_parser("show"); a.add_argument("id")
    a=sub.add_parser("verify"); a.add_argument("id")
    a=sub.add_parser("export"); a.add_argument("id"); a.add_argument("format",choices=["json","html","csv","pdf","jsonl"]); a.add_argument("output",type=Path)
    a=sub.add_parser("import-intel"); a.add_argument("csv",type=Path)
    a=sub.add_parser("refresh-intel"); a.add_argument("id")
    a=sub.add_parser("lookup"); a.add_argument("provider",choices=["malwarebazaar","virustotal","abuseipdb","urlhaus","urlscan"]); a.add_argument("type"); a.add_argument("value"); a.add_argument("--consent",action="store_true")
    a=sub.add_parser("dns"); a.add_argument("domain"); a.add_argument("--consent",action="store_true")
    a=sub.add_parser("ai"); a.add_argument("id"); a.add_argument("--model",default="qwen2.5:3b")
    a=sub.add_parser("mailbox"); a.add_argument("--host",required=True); a.add_argument("--user",required=True); a.add_argument("--folder",default="INBOX"); a.add_argument("--limit",type=int,default=10)
    a.add_argument("--interval",type=int,default=0,help="Repeat every N seconds, or once by default"); a.add_argument("--consent",action="store_true")
    a=sub.add_parser("evaluate-ml"); a.add_argument("dataset",type=Path)
    a=sub.add_parser("train-ml"); a.add_argument("dataset",type=Path)
    sub.add_parser("doctor")
    args=p.parse_args()
    try:
        if args.cmd=="serve":
            import uvicorn
            from .api import create_app
            uvicorn.run(create_app(args.data_dir),host="127.0.0.1",port=args.port)
            return
        if args.cmd=="doctor": emit(integration_status()); return
        if args.cmd in ("evaluate-ml","train-ml"):
            from .ml import evaluate
            emit(evaluate(args.dataset,Store(args.data_dir).root/"classifier.json" if args.cmd=="train-ml" else None)); return
        store=Store(args.data_dir)
        if args.cmd=="analyze":
            result=[]
            for path in args.files:
                if path.stat().st_size>MAX_EMAIL: raise ValueError(f"{path.name} exceeds 16 MiB.")
                for r in ingest(store,path.read_bytes(),path.name,args.deep,args.trusted_authserv,args.verify_dkim):
                    result.append({"id":r["id"],"filename":r["filename"],"subject":r["message"]["subject"],"risk":r["risk"],"findings":len(r["findings"])})
            emit(result)
        elif args.cmd=="cases": emit(store.list(args.search))
        elif args.cmd=="show": emit(store.get(args.id))
        elif args.cmd=="verify": emit(store.verify(args.id))
        elif args.cmd=="import-intel": emit(import_csv(store,args.csv))
        elif args.cmd=="refresh-intel": emit(store.refresh_intel(args.id))
        elif args.cmd=="lookup": emit(passive_lookup(store,args.provider,args.type,args.value,args.consent))
        elif args.cmd=="export":
            r=store.get(args.id)
            if not r: raise ValueError("Unknown case.")
            functions={"json":json_report,"html":html_report,"csv":ioc_csv,"pdf":pdf_report,"jsonl":lambda r:(json.dumps(siem_event(r))+"\n").encode()}
            args.output.write_bytes(functions[args.format](r)); print(args.output)
        elif args.cmd=="dns":
            if not args.consent: raise ValueError("DNS queries require --consent.")
            from .dnscheck import snapshot
            emit(snapshot(args.domain))
        elif args.cmd=="ai":
            from .ai import summarize
            r=store.get(args.id)
            if not r: raise ValueError("Unknown case.")
            emit(summarize(r,args.model))
        elif args.cmd=="mailbox":
            if not args.consent: raise ValueError("Only use an authorized mailbox; explicit --consent required.")
            if args.interval and args.interval<60: raise ValueError("Interval must be 0 or at least 60 seconds.")
            from .monitor import collect
            while True:
                emit(collect(store,args.host,args.user,args.folder,args.limit))
                if not args.interval: break
                time.sleep(args.interval)
    except KeyboardInterrupt: return
    except (ValueError, OSError, ImportError) as exc:
        print(f"Error: {exc}",file=sys.stderr); raise SystemExit(1)
if __name__=="__main__": main()
