"""Safe, non-interactive exports. No remote assets or active email HTML."""
import csv
import html
import io
import json
from .utils import defang
from .sections import summary

def json_report(report):
    return json.dumps(report,ensure_ascii=False,indent=2).encode()

def ioc_csv(report):
    out=io.StringIO()
    writer=csv.writer(out)
    writer.writerow(["type","indicator_defanged","sources"])
    for i in report["iocs"]:
        def safe(s):
            s=str(s)
            return "'"+s if s.lstrip().startswith(("=","+","-","@")) or s.startswith(("\t","\r","\n")) else s
        writer.writerow([safe(i["type"]),safe(i["display"]),safe("; ".join(i["sources"]))])
    return out.getvalue().encode("utf-8-sig")

def v5lines(r):
    v=r.get("v5")
    if not v:return []
    return ["V5 assessment — "+v["verdict"],*v["reasons"],*v["gaps"],v["note"]]

def html_report(r):
    e=lambda s:html.escape(str("" if s is None else s))
    rows=lambda data: "".join("<tr>"+"".join("<td>"+e(x)+"</td>" for x in row)+"</tr>" for row in data)
    header=rows([(k,v) for k,v in r["message"].items() if k!="body_excerpt"])
    findings=rows([(f["severity"],"+"+str(f.get("contribution","?")),f["title"],f["evidence"],f["recommendation"]) for f in r["findings"]])
    iocs=rows([(i["type"],i["display"],", ".join(i["sources"])) for i in r["iocs"]])
    att=rows([(a["filename"],a["kind"],a["size"],a["hashes"]["sha256"]) for a in r["attachments"]])
    auth=rows([(a["authserv_id"],str(a["trusted_by_configuration"]),a["raw"]) for a in r["authentication"]])
    routing=rows([(a["position"],a["raw"]) for a in r["routing"]])
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
    <title>MailEvidence investigation</title><style>body{{font:15px system-ui;background:#f5f7fa;margin:30px;color:#182436}}main{{max-width:1100px;margin:auto}}table{{border-collapse:collapse;width:100%;background:white;table-layout:fixed}}th,td{{border:1px solid #dce3ed;padding:10px;text-align:left;overflow-wrap:anywhere}}h1{{font-size:30px}}.score{{font-size:32px;color:#243c69}}small{{color:#456}}h2{{margin-top:32px}}</style>
    <main><h1>MailEvidence investigation report</h1><p>{e(r['filename'])} · {e(r['analyzed_at'])}</p>
    <div class="score">{e(r['risk']['score'])}/100 · {e(r['risk']['level']).upper()}</div><p>{e(r['risk']['note'])}</p>
    <p>Case {e(r.get('id'))} · {e(r.get('status'))} · {len(r['findings'])} findings · {len(r['iocs'])} indicators</p>
    {"".join("<p>"+e(line)+"</p>" for line in v5lines(r))}
    <h2>Investigation brief</h2><p>{e(" · ".join(r.get("brief",[])))}</p>
    <p>Analyst decision · {e(r.get("decision",{}).get("label","unreviewed"))}{(" · "+e(", ".join(r["decision"]["tags"]))) if r.get("decision",{}).get("tags") else ""}</p>
    <h2>Analyst triage</h2><p>{e(r.get('review',{}).get('route'))}</p>
    <p>{e(" · ".join(r.get("review",{}).get("reasons",[])))}</p>
    <ul>{''.join('<li>'+e(x)+'</li>' for x in r.get('review',{}).get('checks',[]))}</ul>
    <table>{rows(r.get('classifier',{}).items())}</table>
    {"<h2>Section analysis (advisory)</h2><ul>"+ "".join("<li>"+e(x)+"</li>" for x in summary(r))+"</ul>" if r.get("sections") else ""}
    <h2>Review priorities</h2><ol>{''.join('<li>'+e(f["recommendation"])+'</li>' for f in sorted(r["findings"],key=lambda f:-f.get("contribution",f["points"]))[:3])}</ol>
    <p>Original SHA-256: {e(r.get("evidence",{}).get("original_sha256",r["hashes"]["sha256"]))}</p>
    <p>Evidence SHA-256: {e(r['hashes']['sha256'])}</p>
    <h2>Message</h2><table>{header}</table><h2>Findings</h2><table><tr><th>Severity</th><th>Points</th><th>Finding</th><th>Evidence</th><th>Recommendation</th></tr>{findings}</table>
    <h2>Authentication (header claims)</h2><table><tr><th>Authserv ID</th><th>Configured trust</th><th>Header</th></tr>{auth}</table>
    <h2>Routing claims</h2><table>{routing}</table><h2>Attachments</h2><table><tr><th>Name</th><th>Detected type</th><th>Bytes</th><th>SHA-256</th></tr>{att}</table>
    <h2>Indicators</h2><table><tr><th>Type</th><th>Defanged indicator</th><th>Sources</th></tr>{iocs}</table>
    <h2>Coverage</h2><table>{rows(fields(r["coverage"]))}</table>
    <p>Finding scores are uncalibrated triage weights, not probabilities. A missing finding is not proof of safety.</p></main></html>""".encode()

def fields(data):
    def display(value):
        if isinstance(value,bool):return "Yes" if value else "No"
        if isinstance(value,list):return " · ".join(map(display,value)) or "None recorded"
        if isinstance(value,dict):return " · ".join(k+" "+v for k,v in fields(value))
        return str(value) if value is not None else "Unavailable"
    return [(k.replace("_"," ").capitalize(),display(v)) for k,v in data.items()]

def pdf_report(r):
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, KeepTogether
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.pagesizes import A4
    from xml.sax.saxutils import escape
    out=io.BytesIO()
    doc=SimpleDocTemplate(out,pagesize=A4,title="MailEvidence investigation",rightMargin=45,leftMargin=45)
    styles=getSampleStyleSheet()
    story=[]
    def p(s,style="BodyText"):
        story.append(Paragraph(escape(str("" if s is None else s)),styles[style])); story.append(Spacer(1,3))
    from reportlab.platypus import Table, TableStyle
    from reportlab.lib import colors
    from reportlab.lib.styles import ParagraphStyle
    navy=colors.HexColor("#12344a")
    teal=colors.HexColor("#116762")
    for name in ("Heading2","Heading3"):
        styles[name].textColor=teal if name=="Heading2" else navy
        styles[name].spaceBefore=8
        styles[name].spaceAfter=3
    styles["Title"].textColor=navy
    styles["Title"].alignment=0
    styles["BodyText"].spaceBefore=0
    styles["Heading1"].textColor=colors.white
    styles["Heading1"].backColor=colors.HexColor({"critical":"#99243e","high":"#9d391a","medium":"#805508"}.get(r["risk"]["level"],"#12625d"))
    styles["Heading1"].borderPadding=6
    styles["Heading1"].spaceBefore=10
    styles["Heading1"].spaceAfter=12
    def matrix(data):
        cell=ParagraphStyle("Cell",fontSize=9,leading=12,textColor=navy)
        values=[]
        for k,v in fields(data):
            for i in range(0,max(1,len(v)),480):
                values.append([Paragraph(escape(k if not i else "Continued"),cell),Paragraph(escape(v[i:i+480]),cell)])
        if not values:return
        t=Table(values,colWidths=[132,doc.width-132],hAlign="LEFT")
        t.setStyle(TableStyle([("VALIGN",(0,0),(-1,-1),"TOP"),
            ("ROWBACKGROUNDS",(0,0),(-1,-1),[colors.HexColor("#edf4f8"),colors.HexColor("#f7fafc")]),
            ("BACKGROUND",(0,0),(0,-1),colors.HexColor("#dcebea")),
            ("TOPPADDING",(0,0),(-1,-1),6),("BOTTOMPADDING",(0,0),(-1,-1),6)]))
        story.extend([t,Spacer(1,9)])
    p("MailEvidence · Investigation report","Title")
    p(r["filename"]+" · "+r["analyzed_at"])
    p(f"Risk: {r['risk']['score']}/100 ({r['risk']['level'].upper()})","Heading1")
    p(r["risk"]["note"])
    for line in v5lines(r):p(line)
    p("Original evidence SHA-256: "+r.get("evidence",{}).get("original_sha256",r["hashes"]["sha256"]))
    p("Case "+str(r.get("id","unsaved"))+" / "+r.get("status","open"))
    if r.get("reanalysis_of"): p("Reanalysis of "+r["reanalysis_of"])
    p("Investigation brief","Heading2")
    for line in r.get("brief",[]): p(line)
    decision=r.get("decision",{})
    p("Analyst decision · "+decision.get("label","unreviewed")+(" · "+", ".join(decision["tags"]) if decision.get("tags") else ""))

    p("Review priorities","Heading2")
    p(f"{len(r['findings'])} findings   |   {len(r['iocs'])} indicators   |   {len(r['attachments'])} attachments")
    for item in sorted(r["findings"],key=lambda f:-f.get("contribution",f["points"]))[:3]:
        p(item["recommendation"])
    if r.get("review"):
        a=r["review"]
        p(a["route"],"Heading2")
        for line in a["reasons"]+a["checks"]: p(line)
    if r.get("classifier"):
        p("Classifier assessment · advisory","Heading2")
        matrix(r["classifier"])
    if r.get("sections"):
        start=len(story)
        p("Section analysis (advisory)","Heading2")
        for line in summary(r):p(line)
        story[start:]=[KeepTogether(story[start:])]
    p("Message","Heading2")
    for k,v in r["message"].items():
        if k!="body_excerpt": p(f"{k}: {v}")
    p("Findings","Heading2")
    for f in r["findings"]:
        p(f"{f['severity'].upper()}: {f['title']}","Heading3"); p(f["evidence"]); p(f["recommendation"])
    p("Authentication and routing (unverified unless independently established)","Heading2")
    for a in r["authentication"]: p(a["raw"])
    for a in r["routing"]: p(a["raw"])
    p("Attachment evidence","Heading2")
    if not r["attachments"]: p("No attachments recorded.")
    for a in r["attachments"]: p(f"{a['filename']} · {a['kind']} · SHA-256 {a['hashes']['sha256']}")
    p("Indicators (defanged)","Heading2")
    for i in r["iocs"]: p(f"{i['type']}: {i['display']}")
    p("Coverage","Heading2"); matrix(r["coverage"])
    def footer(canvas,doc):
        canvas.saveState()
        canvas.setFillColorRGB(0.10,0.27,0.36)
        canvas.setFont("Helvetica",9)
        canvas.drawString(45,32,"MAIL EVIDENCE    /    INVESTIGATION    ·    Handle as confidential")
        canvas.drawRightString(A4[0]-45,32,str(doc.page))
        canvas.restoreState()
    doc.build(story,onFirstPage=footer,onLaterPages=footer)
    return out.getvalue()

def siem_event(r):
    return {"event":{"kind":"alert" if r["risk"]["score"]>=50 else "event","category":["email"],"created":r["analyzed_at"]},
            "provider":"MailEvidence","v5":r.get("v5"),"case_id":r.get("id"),"risk":r["risk"],"sha256":r["hashes"]["sha256"],
            "findings":[{"code":f["code"],"severity":f["severity"],"title":f["title"]} for f in r["findings"]],
            "ioc_count":len(r["iocs"]),"schema":r.get("schema_version"),"coverage":r["coverage"]["mode"],"original_sha256":r.get("evidence",{}).get("original_sha256"),"rule_ids":[x["code"] for x in r["findings"]]}
