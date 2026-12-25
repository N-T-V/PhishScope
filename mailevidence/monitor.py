"""Explicit read-only mailbox collection using IMAP over TLS; no mail is sent or deleted."""
import imaplib
import os
import ssl
import re
from .config import MAX_EMAIL
from .service import ingest
from .utils import hashes

def collect(store,host,user,folder="INBOX",limit=10,password=None):
    password=password or os.environ.get("IMAP_PASSWORD")
    if not password: raise ValueError("Set IMAP_PASSWORD in the environment (never commit it).")
    if not 1<=limit<=50: raise ValueError("Limit must be 1–50.")
    total_bytes=0
    count=0; duplicate=0; skipped=0
    ctx=ssl.create_default_context()
    with imaplib.IMAP4_SSL(host,ssl_context=ctx,timeout=15) as client:
        client.login(user,password)
        typ,_=client.select(folder,readonly=True)
        if typ!="OK": raise ValueError("Cannot select configured mailbox.")
        typ,items=client.uid("search",None,"ALL")
        if typ!="OK": raise ValueError("Mailbox search failed.")
        for uid in reversed(items[0].split()[-limit:]):
            typ,meta=client.uid("fetch",uid,"(RFC822.SIZE)")
            size=re.search(rb"RFC822.SIZE (\d+)",b" ".join(x for x in meta if isinstance(x,bytes)))
            if typ!="OK" or not size or int(size.group(1))>MAX_EMAIL:
                skipped+=1; continue
            typ,parts=client.uid("fetch",uid,"(BODY.PEEK[])")
            data=next((x[1] for x in parts if isinstance(x,tuple) and isinstance(x[1],bytes)),None)
            if typ!="OK" or not data or len(data)>MAX_EMAIL:
                skipped+=1; continue
            total_bytes+=len(data)
            if total_bytes>64*1024*1024:
                skipped+=1; continue
            digest=hashes(data)["sha256"]
            with store.connect() as c:
                exists=c.execute("SELECT 1 FROM cases WHERE sha256=? LIMIT 1",(digest,)).fetchone()
            if exists:
                duplicate+=1; continue
            try: count+=len(ingest(store,data,f"mailbox-{uid.decode()}.eml"))
            except ValueError: skipped+=1
    return {"ingested":count,"duplicates":duplicate,"skipped":skipped,"bytes_received":total_bytes}
