"""Analysis pipeline for email bytes with bounded inputs and evidence provenance."""
import io
import mailbox
import os
import tempfile
from pathlib import Path
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone
from difflib import SequenceMatcher
from .config import *
from .utils import *
from .content import extract_content
from .attachments import inspect

AUTH_PATTERN = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|policy|bestguesspass)\b", re.I)
KNOWN_BRANDS = {"paypal.com","microsoft.com","google.com","apple.com","amazon.com","facebook.com","netflix.com","office.com","outlook.com"}

class AnalysisError(ValueError):
    pass

def text_part(part, coverage=None):
    try:
        raw = part.get_payload(decode=True) or b""
        if not isinstance(raw, bytes):
            return ""
        if coverage is not None and len(raw)>MAX_TEXT:
            coverage["section_input_limited"]=True
        try:
            return raw[:MAX_TEXT].decode(part.get_content_charset() or "utf-8", errors="replace")
        except (LookupError, UnicodeError):
            return raw[:MAX_TEXT].decode("utf-8", errors="replace")
    except (ValueError, TypeError):
        return ""

def _auth(msg, trusted_authserv):
    entries = []
    trusted = {x.strip().lower() for x in trusted_authserv if x.strip()}
    for val in msg.get_all("Authentication-Results", [])[:30]:
        v = clean(val, 4000)
        authserv = v.split(";",1)[0].strip().split(" ")[0].lower()
        entries.append({"header":"Authentication-Results","authserv_id":authserv,"trusted_by_configuration":authserv in trusted,
                        "results":[{"method":m.lower(),"result":r.lower()} for m,r in AUTH_PATTERN.findall(v)],"raw":v})
    for val in msg.get_all("Received-SPF", [])[:20]:
        v = clean(val, 2000)
        result = v.split()[0].lower() if v.strip() else "unknown"
        entries.append({"header":"Received-SPF","authserv_id":"","trusted_by_configuration":False,
                        "results":[{"method":"spf","result":result}],"raw":v})
    return entries

def _dkim_verify(raw):
    """Opt-in current DNS verification, not a recreation of historical delivery."""
    try:
        import dkim
    except ImportError:
        return {"status":"unavailable","detail":"Install dkimpy for optional DNS verification."}
    try:
        return {"status":"pass" if dkim.verify(raw, timeout=4) else "fail",
                "detail":"Current DNS lookup; signature/key state may have changed."}
    except Exception:
        return {"status":"error","detail":"Verification could not be completed."}

def analyze_email(raw, filename="message.eml", deep=False, trusted_authserv=(), verify_dkim=False, extra=None, section_parts=None):
    if not raw or len(raw)>MAX_EMAIL:
        raise AnalysisError("Email is empty or exceeds the 16 MiB limit.")
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        if not list(msg.keys()):
            raise AnalysisError("Input contains no recognizable email headers.")
    except (ValueError, TypeError, RecursionError) as e:
        raise AnalysisError("Unable to parse email safely.") from e
    import time
    deadline=time.monotonic()+90
    fs, attachments, iocs, plain, html = [], [], {}, [], []
    coverage = {"mode":"deep-static" if deep else "offline-basic","part_limit":False,"attachment_limit":False,
                "trusted_authserv_ids":list(trusted_authserv),"network_dkim":bool(verify_dkim)}
    def add(*a): fs.append(finding(*a))
    def ioc(typ,val,source):
        if not val or len(str(val)) > 4096 or len(iocs) >= 2000:
            return
        key = (typ,str(val))
        item = iocs.setdefault(key,{"type":typ,"value":str(val),"display":defang(val) if typ in {"url","domain","ip","email"} else str(val),"sources":[]})
        if source not in item["sources"] and len(item["sources"]) < 12:
            item["sources"].append(source)
    safe_headers = [{"name":clean(k,100),"value":clean(v,4000)} for k,v in list(msg.items())[:200]]
    sender_name,sender = address(msg.get("From"))
    _,reply = address(msg.get("Reply-To"))
    _,ret = address(msg.get("Return-Path"))
    recipient = clean(msg.get("To"),2000)
    sender_domain = domain(sender)
    for v,source in [(sender,"from"),(reply,"reply-to"),(ret,"return-path")]:
        if v:
            ioc("email",v,source)
            ioc("domain",domain(v),source)
    if not sender:
        add("missing_sender","header","medium",12,"Missing or unparseable sender","From not available","Verify the original message source.")
    if len(msg.get_all("From",[])) > 1:
        add("multiple_from","header","high",20,"Multiple From headers","More than one From","Review header integrity.")
    if reply and sender_domain and domain(reply) and domain(reply) != sender_domain:
        add("reply_domain","header","medium",15,"Reply-To domain differs from From",f"{sender} → {reply}","Confirm reply address via an independent channel.")
    if ret and domain(ret) and sender_domain and domain(ret)!=sender_domain:
        add("return_domain","header","low",5,"Return-Path domain differs from From",f"{ret} vs {sender}","Legitimate mailing services can also cause this.")
    for claimed in EMAIL_RE.findall(sender_name):
        if domain(claimed) != sender_domain:
            add("display_impersonation","header","high",25,"Display name contains different email",sender_name,"Verify the actual From address.")
    for claimed in DOMAIN_RE.findall(sender_name):
        if claimed.lower() != sender_domain and not sender_domain.endswith("."+claimed.lower()):
            add("display_impersonation","header","medium",18,"Display name contains a different domain",sender_name,"Review possible impersonation.")
    for brand in KNOWN_BRANDS:
        label = sender_domain.split(".")[0]
        target = brand.split(".")[0]
        if label and len(target)>=5 and label!=target and not sender_domain.endswith("."+brand) and SequenceMatcher(None,label,target).ratio()>=0.82:
            add("lookalike_domain","header","medium",18,"Possible lookalike sender domain",f"{sender_domain} resembles {brand}","Validate registered domain ownership; similarity is not proof.")
            break
    if not msg.get("Message-ID"):
        add("missing_message_id","header","low",4,"Message-ID absent","No Message-ID header","Low-weight anomaly; some exporters omit this.")
    date_str = clean(msg.get("Date"))
    if date_str:
        try:
            dt = parsedate_to_datetime(date_str)
            if dt.tzinfo and dt.timestamp() > datetime.now(timezone.utc).timestamp()+86400*2:
                add("future_date","header","medium",10,"Email date unusually far in the future",date_str,"Review clock and message provenance.")
        except (ValueError, TypeError, OverflowError):
            add("invalid_date","header","low",5,"Invalid email date",date_str,"Review original headers.")
    hops = []
    for index,val in enumerate(msg.get_all("Received",[])[:60]):
        v = clean(val,3000)
        hop_ips = ips(v)
        stamp = v.rsplit(";",1)[-1].strip() if ";" in v else ""
        for ip in hop_ips:
            ioc("ip",ip,"received")
        hops.append({"position":index+1,"raw":v,"ips":hop_ips,"public_ips":[ip for ip in hop_ips if public_ip(ip)],"timestamp":stamp,
                     "trust":"unverified header claim"})
    for key in ("X-Originating-IP","X-Sender-IP","X-Client-IP"):
        for val in msg.get_all(key,[])[:10]:
            for ip in ips(str(val)):
                ioc("ip",ip,key)
    auth = _auth(msg,trusted_authserv)
    for a in auth:
        for entry in a["results"]:
            if entry["result"] in {"fail","softfail"}:
                trust = a["trusted_by_configuration"]
                add("auth_"+entry["method"],"authentication","high" if trust else "medium", 22 if trust else 9,
                    f"{entry['method'].upper()} reported {entry['result']}",
                    (a["authserv_id"] or a["header"]) + (" (configured ID)" if trust else " (unverified claim)"),
                    "Validate the trusted receiving gateway; stored headers can be forged.")
    for method in ("spf","dkim","dmarc"):
        claims={x["result"] for a in auth for x in a["results"] if x["method"]==method}
        if "pass" in claims and claims.intersection({"softfail","fail"}):
            add("auth_conflict_"+method,"authentication","medium",0,"Conflicting "+method.upper()+" claims","Multiple headers disagree","Check receiving gateway records.")
    coverage["authentication_basis"]="Header claims only unless separately verified"
    alignment=[]
    for a in auth:
        # Compare exact claimed identifier domains only. Relaxed organizational-domain
        # matching requires a maintained Public Suffix List and isn't inferred.
        for method, field in [("spf","smtp.mailfrom"), ("dkim","header.d"), ("dmarc","header.from")]:
            for match in re.finditer(r"(?i)\b"+re.escape(field)+r'\s*=\s*["\']?([^;\s"\']+)',a["raw"]):
                value=match.group(1).lower().rstrip(".")
                claimed=domain(value) if "@" in value else value
                alignment.append({"method":method,"identifier":claimed,"from_domain":sender_domain,
                    "exact_alignment":bool(sender_domain and claimed==sender_domain),
                    "source":a["authserv_id"] or a["header"],"note":"Claimed header identifiers; not a verified DMARC outcome."})
    if not auth:
        coverage["auth_results"]="not present; not a pass"
    dkim_result = _dkim_verify(raw) if verify_dkim and msg.get("DKIM-Signature") else {"status":"not_requested" if not verify_dkim else "signature_absent"}
    if dkim_result["status"]=="fail":
        add("dkim_current_fail","authentication","medium",12,"Current DKIM verification failed","DNS verification","This may reflect modification or key rotation.")
    # Iterative traversal avoids unbounded recursion in this analysis phase.
    stack = [msg]
    processed = 0
    while stack:
        part = stack.pop()
        processed += 1
        if processed > MAX_PARTS:
            coverage["part_limit"] = True
            break
        if part.is_multipart():
            payload = part.get_payload()
            if isinstance(payload,list):
                stack.extend(reversed(payload[:MAX_PARTS]))
            continue
        mime = part.get_content_type()
        fname = part.get_filename()
        disposition = part.get_content_disposition()
        if fname or disposition == "attachment" or mime not in {"text/plain","text/html"}:
            data = part.get_payload(decode=True)
            if not isinstance(data,bytes):
                continue
            if len(data)>MAX_ATTACHMENT or len(attachments)>=40:
                coverage["attachment_limit"]=True
                continue
            import time
            allowed=deep and time.monotonic()<deadline
            if deep and not allowed:
                coverage["deep_budget_exhausted"]=True
            a,f = inspect(fname or f"inline-{processed}",mime,data,allowed)
            attachments.append(a)
            fs.extend(f)
            for kind,h in a["hashes"].items():
                ioc(kind,h,"attachment:"+a["filename"])
        elif mime=="text/plain":
            if sum(map(len,plain))<MAX_TEXT:
                plain.append(text_part(part,coverage))
            else:
                coverage["section_input_limited"]=True
        elif mime=="text/html":
            if sum(map(len,html))<MAX_TEXT:
                html.append(text_part(part,coverage))
            else:
                coverage["section_input_limited"]=True
    extra_text = "\n".join(a["extracted_text"]+"\n"+"\n".join(a["qr_codes"]) for a in attachments)
    subject = clean(msg.get("Subject"),500)
    if section_parts is not None:
        if plain:
            section_parts.append(("Plain", "\n".join(plain)[:MAX_TEXT]))
        coverage["section_input_limited"]=bool(coverage.get("section_input_limited") or coverage.get("part_limit") or
            any(sum(len(s)+1 for s in parts)>MAX_TEXT for parts in (plain,html)))
        coverage["section_scope"]="Sampled visible body text, up to 256000 input units per format. Sections use up to 150 words or 6000 characters. Quotes are estimated."
    links, body, content_findings, html_meta = extract_content(subject+"\n"+"\n".join(plain)+"\n"+extra_text,"\n".join(html),section_parts)
    fs.extend(content_findings)
    if re.search(r"(?i)\b(wire transfer|gift cards?|change (?:my |the )?bank details|update payroll|bank account change)\b",body):
        add("payment_change","content","high",24,"Payment or payroll request","Financial change language","Confirm independently using a known contact.")
    for link in links:
        sources=[]
        for a in attachments:
            if any(link["url"] in code for code in a["qr_codes"]):
                sources.append("QR · "+a["filename"])
            if link["url"] in a["extracted_text"]:
                sources.append(("PDF" if a["kind"]=="pdf" else "OCR")+" · "+a["filename"])
        if sources:
            if link["source"]!="plain" or link["url"] in subject+"\n"+"\n".join(plain):
                sources.insert(0,link["source"])
            link["source"]=" / ".join(sources)
        ioc("url",link["url"],link["source"])
        ioc("domain",link["domain"],link["source"])
        h = link["domain"]
        try:
            ipaddress.ip_address(h)
            ioc("ip",h,"url")
        except ValueError:
            pass
    for x in EMAIL_RE.findall(body[:MAX_TEXT])[:200]:
        ioc("email",x.lower(),"body")
    for ip in ips(body[:MAX_TEXT])[:200]:
        ioc("ip",ip,"body")
    file_hashes = hashes(raw)
    ioc("sha256",file_hashes["sha256"],"email")
    dup = {}
    for a in attachments:
        dup.setdefault(a["hashes"]["sha256"],[]).append(a["filename"])
    for h,names in dup.items():
        if len(names)>1:
            add("duplicate_attachment","attachment","low",4,"Duplicate attachment contents",", ".join(names),"Review duplicates; this is not proof of malicious intent.")
    coverage["scan_gaps"]=[a["filename"]+" · "+tool+" · "+v["status"] for a in attachments for tool,v in a["tools"].items() if v["status"]!="completed"]
    coverage["scan_gaps"] += [a["filename"]+" · "+str(a["metadata"].get("parser_status") or a["metadata"].get("coverage_note")) for a in attachments if a.get("metadata",{}).get("parser_status") or a.get("metadata",{}).get("coverage_note")]
    fs = dedupe_findings(fs)
    score,level = score_findings(fs)
    return {"schema_version":"2.0","analyzed_at":utcnow(),"filename":safe_filename(filename),"hashes":file_hashes,"email_size":len(raw),
            "message":{"subject":subject,"from":sender,"display_name":sender_name,"to":recipient,"reply_to":reply,
                       "return_path":ret,"date":date_str,"message_id":clean(msg.get("Message-ID")),"body_excerpt":clean(body,6000)},
            "headers":safe_headers,"routing":hops,"authentication":auth,"authentication_alignment":alignment,"dkim_verification":dkim_result,
            "links":links,"attachments":attachments,"iocs":list(iocs.values()),"html_indicators":html_meta,
            "findings":fs,"risk":{"score":score,"level":level,"method":"highest weight per rule, corroborating markers excluded, capped at 100",
                         "note":"Heuristic triage score; low is not a guarantee of safety."},"coverage":coverage, "intelligence":[]}

def load_messages(data, filename):
    """Yield (raw RFC822 bytes, filename). Converted sources explicitly distinguish original hashes."""
    suffix = Path(filename.lower()).suffix
    if suffix==".mbox":
        with tempfile.TemporaryDirectory(prefix="mailevidence-mbox-") as d:
            p=Path(d)/"mailbox.mbox"
            p.write_bytes(data)
            box=mailbox.mbox(p,create=False)
            try:
                for ix,key in enumerate(box.iterkeys()):
                    if ix>=MAX_MBOX_MESSAGES:
                        raise AnalysisError("MBOX exceeds 100 messages; split it into smaller files.")
                    yield box.get_bytes(key), f"{safe_filename(filename)}#{ix+1}.eml"
            finally:
                box.close()
    elif suffix==".msg":
        try:
            import extract_msg
            from email.message import EmailMessage
        except ImportError as e:
            raise AnalysisError("MSG import requires optional extract-msg dependency.") from e
        with tempfile.TemporaryDirectory(prefix="mailevidence-msg-") as d:
            p=Path(d)/"mail.msg"
            p.write_bytes(data)
            m=extract_msg.openMsg(str(p))
            try:
                converted=EmailMessage()
                for k,v in [("Subject",m.subject),("From",m.sender),("To",m.to),("Date",m.date)]:
                    if v:
                        try: converted[k]=str(v).replace("\r"," ").replace("\n"," ")
                        except (ValueError,TypeError): pass
                for k in ("Message-ID","Reply-To","Return-Path","Received","Authentication-Results","Received-SPF"):
                    header=getattr(m,"header",None)
                    for value in (header.get_all(k,[]) if hasattr(header,"get_all") else [])[:30]:
                        try: converted[k]=str(value).replace("\r"," ").replace("\n"," ")
                        except (TypeError,ValueError): pass
                converted.set_content(str(m.body or "")[:MAX_TEXT])
                h=getattr(m,"htmlBody",None)
                if h:
                    converted.add_alternative(h.decode(errors="replace") if isinstance(h,bytes) else str(h),subtype="html")
                for a in m.attachments[:40]:
                    b=a.data
                    if isinstance(b,bytes) and len(b)<=MAX_ATTACHMENT:
                        converted.add_attachment(b,maintype="application",subtype="octet-stream",filename=safe_filename(a.longFilename or a.shortFilename))
                yield converted.as_bytes(),safe_filename(filename)+".converted.eml"
            finally: m.close()
    elif suffix in {".eml",".txt",".mime",".rfc822",""}:
        yield data,safe_filename(filename)
    else:
        raise AnalysisError("Supported inputs: EML, MSG (optional), MBOX, MIME and raw text.")
