"use strict";
const $ = id => document.getElementById(id);
const elem = (tag, value="", cls="") => {const e=document.createElement(tag); if(value!==null)e.textContent=String(value);if(cls)e.className=cls;return e;};
const clear = node=>node.replaceChildren();
const put = (node,...children)=>{for(const child of children)node.append(child);return node;};
const button=(txt,fn,cls="secondary")=>{const b=elem("button",txt,cls);b.type="button";b.addEventListener("click",fn);return b;};
const badge=level=>elem("span",level,"badge "+(["critical","high","medium","low"].includes(level)?level:"neutral"));
const defang=s=>String(s).replace(/https:\/\//gi,"hxxps://").replace(/http:\/\//gi,"hxxp://").replaceAll("[.]",".").replaceAll(".","[.]");
let currentCase=null, activeTab="Summary";
async function api(path,options={}){const res=await fetch(path,{cache:"no-store",...options});if(!res.ok){let msg="Request failed ("+res.status+")";try{const body=await res.json();if(typeof body.detail==="string")msg=body.detail;}catch{}throw new Error(msg);}return res.json();}
function table(headers,rows){if(!rows.length)return elem("div","No results yet.","empty");const wrap=elem("div",null,"table-wrap"),t=elem("table",null,"table"),head=elem("thead"),hr=elem("tr");headers.forEach(h=>hr.append(elem("th",h)));head.append(hr);t.append(head);const body=elem("tbody");rows.forEach(row=>{const tr=elem("tr");row.forEach(x=>{const td=elem("td");if(x instanceof Node)td.append(x);else td.textContent=x===null||x===undefined?"—":String(x);tr.append(td);});body.append(tr);});t.append(body);wrap.append(t);return wrap;}
function showPage(page){window.scrollTo(0,0);document.querySelectorAll(".page").forEach(p=>p.classList.toggle("hidden",p.id!==page));document.querySelectorAll(".nav").forEach(b=>b.classList.toggle("active",b.dataset.page===(page==="detail"?"cases":page)));$("page-title").textContent=({models:"Model lab",overview:"Overview",cases:"Investigations",detail:"Investigation detail",indicators:"IOC explorer",activity:"Correlation & activity",review:"Review queue",settings:"Integrations"})[page];if(page==="models"||page==="overview")loadDesk();if(page==="review")loadReview();if(page==="overview")refreshOverview();if(page==="cases")refreshCases();if(page==="indicators")refreshIOCs();if(page==="settings")refreshStatus();if(page==="activity"||page==="settings")loadActivity();}
function casesTable(list,bulk=false){return table(["Subject / sender","Risk","Status","Analyzed"],list.map(c=>{const col=elem("div");col.append(button(c.subject||"(no subject)",()=>openCase(c.id),"case-link"),elem("div",(c.sender||"Unknown sender")+" · Case "+c.id.slice(0,8),"muted small"));return[bulk?put(elem("div",null,"select-row"),pick(c),col):col,riskTag(c.score,c.level),c.status,new Date(c.created).toLocaleString()];}));}

function riskTag(score,level){
  level=level || (score>=75?"critical":score>=50?"high":score>=25?"medium":"low");
  return put(elem("div",null,"risk-tag "+level),badge(level),elem("strong",score+"/100"));
}
function viewRisk(level){
  $("risk-filter").value=level;
  $("case-search").value="";
  showPage("cases");
}
function statIcon(name){
  const paths={
    mail:"M3 5h18v14H3z M3 6l9 7 9-7",
    alert:"M12 3l10 17H2z M12 9v4m0 3v.3",
    folder:"M3 5h7l2 3h9v12H3z",
    target:"M20 12a8 8 0 1 1-16 0 8 8 0 1 1 16 0 M12 1v5m0 12v5M1 12h5m12 0h5 M14 12a2 2 0 1 1-4 0 2 2 0 1 1 4 0"
  };
  const ns="http://www.w3.org/2000/svg",svg=document.createElementNS(ns,"svg"),path=document.createElementNS(ns,"path");
  for(const [k,v] of Object.entries({viewBox:"0 0 24 24",stroke:"currentColor",fill:"none","stroke-width":1.8,"stroke-linejoin":"round","stroke-linecap":"round","aria-hidden":"true"}))svg.setAttribute(k,v);
  path.setAttribute("d",paths[name]);svg.append(path);return svg;
}
async function refreshOverview(){
  try{
    const [o,c]=await Promise.all([api("/api/overview"),api("/api/cases")]);
    const counts=o.levels, urgent=counts.high+counts.critical;
    const strip=$("priority-strip"), level=counts.critical?"critical":"high", n=counts[level];
    strip.hidden=!urgent;
    strip.className="priority-strip "+level;
    $("priority-heading").textContent=n+" "+level+" risk "+(n===1?"case":"cases");
    $("priority-note").textContent="All investigations, including repeat uploads. Keep suspicious links and attachments closed.";
    $("priority-link").textContent="View "+level+" →";
    $("priority-link").onclick=()=>viewRisk(level);
    clear($("stats"));
    for(const [name,value,caption,icon] of [
      ["Analyzed emails",o.total,"All investigations","mail"],
      ["High & critical",urgent,o.total?Math.round(urgent*100/o.total)+"% of analyzed emails":"No cases yet","alert"],
      ["Open cases",o.open,"Pending investigation","folder"],
      ["Unique IOCs",o.indicators,"Across all cases","target"]
    ]){
      $("stats").append(put(elem("div",null,"stat "+icon),statIcon(icon),elem("div",name,"stat-label"),elem("div",value,"stat-value"),elem("div",caption,"stat-caption")));
    }
    $("queue").replaceChildren(elem("strong",o.total),elem("span",o.total===1?"Email":"Emails"));
    clear($("segments")); clear($("risk-bars"));
    let offset=0;
    for(const level of ["critical","high","medium","low"]){
      const count=counts[level],portion=o.total?100*count/o.total:0;
      if(count){
        const ring=document.createElementNS("http://www.w3.org/2000/svg","circle");
        for(const [k,v] of Object.entries({cx:60,cy:60,r:51,fill:"none",stroke:"currentColor","stroke-width":11,pathLength:100,"class":level,"stroke-dasharray":(portion===100?100:portion-Math.min(.85,portion*.1))+" 100","stroke-dashoffset":-offset})) ring.setAttribute(k,v);
        $("segments").append(ring);offset+=portion;
      }
      const row=button("",()=>viewRisk(level),"legend "+level);
      row.append(elem("span",level),elem("strong",count),elem("small",Math.round(portion)+"%"),elem("b","›"));
      $("risk-bars").append(row);
    }
    $("recent").replaceChildren(casesTable(c.slice(0,5)));
  }catch(e){$("recent").textContent=e.message;$("priority-strip").hidden=true;}
}
async function refreshCases(){try{const q=encodeURIComponent($("case-search").value),l=encodeURIComponent($("risk-filter").value);const rows=await api("/api/cases?q="+q+"&level="+l);clear($("case-list"));batchControls();$("case-list").append(casesTable(rows,true));}catch(e){$("case-list").textContent=e.message;}}
async function refreshIOCs(){try{const rows=await api("/api/indicators?q="+encodeURIComponent($("ioc-search").value));clear($("ioc-list"));$("ioc-list").append(table(["Type","Defanged indicator","Cases"],rows.map(x=>[x.type,x.display,x.cases])));}catch(e){$("ioc-list").textContent=e.message;}}
async function refreshStatus(){try{const s=await api("/api/status");clear($("integration-list"));const grid=elem("div",null,"grid-status");for(const [group,items] of Object.entries(s)){if(typeof items!=="object")continue;for(const [name,installed] of Object.entries(items)){grid.append(put(elem("div",null,"tool-status"),elem("span",group+" · "+name),elem("span",installed?"Available / configured":"Not available",installed?"status-ok":"muted")));}}$("integration-list").append(grid);}catch(e){$("integration-list").textContent=e.message;}}
function pairs(obj){const dl=elem("dl",null,"details-pairs");Object.entries(obj).forEach(([k,v])=>dl.append(elem("dt",k.replaceAll("_"," ")),elem("dd",typeof v==="object"?JSON.stringify(v):v??"—")));return dl;}
function panel(title,...content){return put(elem("div",null,"panel"),put(elem("div",null,"panel-head"),elem("h2",title)),...content);}
async function openCase(id){try{currentCase=await api("/api/cases/"+encodeURIComponent(id));activeTab="Summary";showPage("detail");renderCase();}catch(e){alert(e.message);}}
function renderCase(){
const r=currentCase,node=$("case-detail");clear(node);const top=elem("div",null,"panel");
top.append(elem("h2",r.message.subject||"(no subject)","detail-title"),elem("p",(r.message.from||"Unknown sender")+" · "+r.filename,"muted"));

const level=r.risk.level;
const advice={
  critical:"Review immediately. Keep links and attachments closed.",
  high:"Prioritize this message. Verify the sender independently.",
  medium:"Check the sender and link destinations before acting.",
  low:"Review scanner coverage. A low score cannot guarantee safety."
};
const risk=put(elem("div",null,"severity-banner "+level),
  put(elem("div",null,"score-number"),String(r.risk.score),elem("small"," / 100")),
  put(elem("div",null,"verdict"),elem("strong",level+" risk"),elem("div",advice[level]||r.risk.note)),
  put(elem("div",null,"finding-total"),elem("strong",r.findings.length),elem("span",r.findings.length===1?"Finding":"Findings")));
top.append(risk,elem("div",r.risk.note,"muted small"));
const gaps=r.coverage.scan_gaps||[];
if(gaps.length)top.append(elem("p","Incomplete coverage · "+gaps.join(" / "),"medium"));
top.append(elem("p","Case "+r.id+" · "+r.coverage.mode+" · "+r.risk.method,"small muted"));
if(r.reanalysis_of)top.append(button("View earlier case · "+r.reanalysis_of.slice(0,8),()=>openCase(r.reanalysis_of),"case-link"));const controls=elem("div",null,"exports");for(const [fmt,label] of [["json","JSON report"],["html","HTML report"],["pdf","PDF report"],["csv","IOC CSV"],["jsonl","SIEM JSONL"]]){const a=elem("a",label);a.href="/api/cases/"+r.id+"/export/"+fmt;a.download="mailevidence-"+r.id+"."+fmt;controls.append(a);}top.append(controls);node.append(top);
const tabs=elem("div",null,"tabs");for(const t of ["Summary","Headers & auth","URLs","Attachments","IOCs","Case & evidence"]){tabs.append(button(t,()=>{activeTab=t;renderCase();},"tab "+(activeTab===t?"selected":"")));}node.append(tabs);
if(activeTab==="Summary"){
const v=r.v5;
if(v){
 const area=panel("V5 · Combined assessment");
 area.append(elem("h3",v.verdict,v.verdict==="Priority review"?"critical":v.verdict==="No additional warning"?"":"medium"));
 area.append(elem("p",v.model_available?"Local model completed":"Fallback · Local model unavailable","small muted"));
 for(const reason of v.reasons)area.append(elem("div",reason,"review-reason"));
 for(const gap of v.gaps)area.append(elem("p",gap,"medium"));
 area.append(elem("p",v.note,"small muted"));node.append(area);
}else{
 node.append(panel("Earlier investigation",elem("p","This saved case predates automatic V5 assessment. Use Case & evidence to reanalyze a supported original message, or import it again.","muted")));
}
if(r.brief)node.append(panel("Investigation brief",...r.brief.map(x=>elem("p",x)),decisionLine(r)));renderAssessment(node,r);renderSections(node,r);const fs=elem("div");if(!r.findings.length)fs.append(elem("div","No rule matches detected. This does not establish safety.","empty"));
for(const f of [...r.findings].sort((a,b)=>b.points-a.points)){const x=elem("div",null,"finding");x.append(badge(f.severity),elem("h3",f.title),elem("p",defang(f.evidence),"muted"),elem("p",f.recommendation),elem("div","(+"+(f.contribution??f.points)+")  "+(f.confidence_basis||"legacy")+" · weight "+f.points+" · "+f.category,"muted small"));fs.append(x);}
node.append(panel("Findings ("+r.findings.length+")",fs));
const body=elem("pre",defang(r.message.body_excerpt),"output");node.append(panel("Inert message excerpt",body));
const related=table(["Related case","Shared URL/hash matches","Risk"],r.related_cases.map(c=>[button(c.subject||c.id,()=>openCase(c.id),"case-link"),c.shared_indicators,badge(c.level)]));node.append(panel("Related investigations",related));
}else if(activeTab==="Headers & auth"){
node.append(panel("Message metadata",pairs(Object.fromEntries(Object.entries(r.message).filter(([k])=>k!=="body_excerpt")))),panel("Authentication results — unverified header claims",table(["Header","Authserv ID","Configured trust","Raw value"],r.authentication.map(a=>[a.header,a.authserv_id,a.trusted_by_configuration?"Configured ID":"Unverified",a.raw])),elem("pre",JSON.stringify({dkim_verification:r.dkim_verification,claimed_identifier_alignment:r.authentication_alignment},null,2),"output")),panel("Received hops (latest first; claims)",table(["Hop","Public IPs","Timestamp","Header"],r.routing.map(h=>[h.position,h.public_ips.join(", "),h.timestamp,h.raw]))),panel("Raw headers (inert text)",table(["Header","Value"],r.headers.map(h=>[h.name,h.value]))));
}else if(activeTab==="URLs"){node.append(panel("Extracted links",table(["Defanged destination","Displayed label","Source"],r.links.map(l=>[l.display,defang(l.label),l.source])),pairs(r.html_indicators)));}
else if(activeTab==="Attachments"){
node.append(panel("Attachments",r.attachments.length?elem("p","No attachment can be opened or executed from this interface.","muted"):elem("div","No attachments detected.","empty")));
for(const a of r.attachments){node.append(panel(a.filename,pairs({size:a.size,declared_mime:a.declared_mime,detected_type:a.kind,...a.hashes}),elem("pre",JSON.stringify({archive:a.archive,pdf_markers:a.pdf_markers,metadata:a.metadata,tools:a.tools,qr_codes:a.qr_codes.map(defang),ocr:a.extracted_text},null,2),"output")));}
}else if(activeTab==="IOCs"){node.append(batchLookup(r),panel("Case indicators",table(["Type","Defanged value","Sources"],r.iocs.map(i=>[i.type,i.display,i.sources.join(", ")]))),panel("Local threat intelligence",table(["Source","Verdict","Indicator","Details"],r.intelligence.map(i=>[i.source,i.verdict+(i.stale?" (expired)":""),defang(i.value),i.detail])),button("Refresh local matches",async()=>{try{currentCase=await api("/api/cases/"+r.id+"/refresh-intel",{method:"POST"});renderCase();}catch(e){alert(e.message);}})));}
else{
if(r.decision)decisionControls(node,r);const status=elem("select");["open","investigating","resolved","false_positive"].forEach(s=>{const o=elem("option",s);o.value=s;status.append(o);});status.value=r.status;const notes=elem("textarea");notes.value=r.notes||"";notes.maxLength=4000;const msg=elem("p","","status");
const form=elem("div",null,"stack");form.append(put(elem("label","Case status"),status),put(elem("label","Analyst notes"),notes),button("Save case",async()=>{try{currentCase=await api("/api/cases/"+r.id,{method:"PATCH",headers:{"Content-Type":"application/json"},body:JSON.stringify({status:status.value,notes:notes.value})});renderCase();$("case-detail").prepend(elem("p","Case saved.","low"));}catch(e){msg.textContent=e.message;}},"primary"),msg);
const verify=elem("pre","","output");node.append(panel("Case management",form),panel("Evidence preservation",pairs(r.evidence),button("Verify local evidence SHA-256",async()=>{try{const check=await api("/api/cases/"+r.id+"/verify");verify.textContent=(check.sha256&&check.original_sha256?"Verified · Both stored hashes match":"Attention · Missing file or hash mismatch")+"\n"+JSON.stringify(check,null,2);}catch(e){verify.textContent=e.message;}}),verify),panel("Analysis coverage",pairs(r.coverage)));
const aiResult=elem("pre","","output");const model=elem("input");model.value=localStorage.getItem("model")||"qwen2.5:3b";
const question=elem("textarea");question.maxLength=600;question.placeholder="Which findings should I prioritize?";const aiBtn=button("Ask local assistant",async()=>{aiBtn.disabled=true;aiResult.textContent="Generating locally…";try{const res=await api("/api/cases/"+r.id+"/ai",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({model:model.value,question:question.value||question.placeholder})});localStorage.setItem("model",model.value);aiResult.textContent=res.summary?res.summary+"\n\nLocal references · "+res.references.join(", "):res.detail;}catch(e){aiResult.textContent=e.message;}finally{aiBtn.disabled=false;}});node.append(panel("Optional local AI",elem("p","Local Ollama prioritizes recorded findings for your question. MailEvidence builds the summary from case evidence. Your question, rule IDs, scores, counts and matched playbook notes go to local Ollama. Use a local-only runtime. Verify advice before acting.","muted"),elem("label","Installed model tag"),model,elem("label","Question"),question,aiBtn,aiResult));
}}
document.querySelectorAll(".nav").forEach(b=>b.addEventListener("click",()=>showPage(b.dataset.page)));$("view-all").addEventListener("click",()=>showPage("cases"));$("back").addEventListener("click",()=>showPage("cases"));$("new-analysis").addEventListener("click",()=>{showPage("overview");$("upload-files").click();});
$("case-refresh").addEventListener("click",refreshCases);$("risk-filter").addEventListener("change",refreshCases);$("case-search").addEventListener("input",refreshCases);$("ioc-refresh").addEventListener("click",refreshIOCs);$("ioc-search").addEventListener("input",refreshIOCs);$("status-refresh").addEventListener("click",refreshStatus);
$("upload-files").addEventListener("change",()=>{$("chosen-files").textContent=Array.from($("upload-files").files).map(f=>f.name).join(" · ");});
const dz=$("dropzone");for(const ev of ["dragenter","dragover"]){dz.addEventListener(ev,e=>{e.preventDefault();dz.classList.add("over");});}for(const ev of ["dragleave","drop"]){dz.addEventListener(ev,e=>{e.preventDefault();dz.classList.remove("over");});}dz.addEventListener("drop",e=>{if(e.dataTransfer.files.length){$("upload-files").files=e.dataTransfer.files;$("upload-files").dispatchEvent(new Event("change"));}});
$("upload-form").addEventListener("submit",async e=>{e.preventDefault();const files=Array.from($("upload-files").files),status=$("upload-status"),b=$("analyze-button");status.className="status";if(files.length>12||files.reduce((s,f)=>s+f.size,0)>16*1024*1024){status.textContent="Select at most 12 files totaling 16 MiB.";status.classList.add("error");return;}if(!files.length)return;const form=new FormData();files.forEach(f=>form.append("files",f));form.append("deep",String($("deep").checked));b.disabled=true;status.textContent="Analyzing and preserving evidence…";try{const res=await api("/api/analyze",{method:"POST",body:form});status.textContent=res.cases.length+" case(s) saved. "+res.errors.map(x=>x.filename+": "+x.error).join(" · ");if(res.errors.length)status.classList.add("error");$("upload-form").reset();$("chosen-files").textContent="";await refreshOverview();if(res.cases.length===1&&!res.errors.length)openCase(res.cases[0].id);}catch(e){status.textContent=e.message;status.classList.add("error");}finally{b.disabled=false;}});
$("provider").addEventListener("change",()=>{$("lookup-type").value=({malwarebazaar:"sha256",abuseipdb:"ip",urlhaus:"url",urlscan:"domain",virustotal:"sha256"})[$("provider").value];});
function setTheme(light){
  document.body.classList.toggle("light",light);
  $("theme").textContent=light?"Black mode":"Cream mode";
  localStorage.setItem("theme",light?"light":"dark");
}
$("theme").onclick=()=>setTheme(!document.body.classList.contains("light"));
setTheme(localStorage.getItem("theme")==="light");
async function loadActivity(){
  try{
    const w=await api("/api/workspace");
    $("quotas").replaceChildren(panel("Daily lookup budget",elem("p","Application limits · reset at midnight UTC. Provider plans may have lower limits.","muted"),
      table(["Service","Requests","Remaining","Cache"],w.usage.map(x=>[x.provider,x.used+" / "+x.limit,String(x.limit-x.used),x.hours+" h"]))),
      panel("Recent requests",table(["Provider","Indicator type","Time","Status","Verdict"],w.history.map(x=>[x.provider,x.type,new Date(x.created).toLocaleString(),x.status,x.verdict||"No verdict"]))));
    $("history").replaceChildren(panel("Shared indicators",relationshipMap(w.groups),elem("p","Select a case to investigate. A shared domain alone does not establish a campaign. Up to 20 cases per group.","muted"),
    table(["Type","Indicator","Peak score","Investigations"],w.groups.map(g=>[g.type,put(elem("div",null,"hub"),elem("strong",g.display),elem("div",groupSize(g),"small muted")),String(g.peak),
      put(elem("div"),...g.ids.map(id=>button(id.slice(0,8),()=>openCase(id),"case-link")))]))),
    panel("Recent case activity",table(["Time","Event","Case"],w.audit.map(x=>[new Date(x.created).toLocaleString(),actionName(x.event),button(x.case_id.slice(0,8),()=>openCase(x.case_id),"case-link")]))));
  }catch(e){$("quotas").textContent=$("history").textContent=e.message;}
}
function resultCard(x){
  const details=put(elem("details"),elem("summary","Technical details"),elem("pre",JSON.stringify(x,null,2),"output"));
  return put(elem("div",null,"finding"),badge(x.status),elem("h3",(x.provider||"Provider")+" · "+(x.verdict||"No verdict")),
    elem("p",x.detail||"No conclusive data."),elem("p",(x.cached?"Cached response":"Lookup")+" · "+(x.checked_at||"Time unavailable"),"muted"),details);
}
const lookup=(provider,type,value)=>api("/api/lookup",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({provider,type,value,consent:true})});
$("lookup-form").oninput=ev=>{if(ev.target!==$("lookup-consent"))$("lookup-consent").checked=false;};
$("lookup-form").onsubmit=async ev=>{
  ev.preventDefault(); if(!$("lookup-consent").checked)return;
  const out=$("lookup-result");out.textContent="Looking up indicator…";$("lookup-consent").checked=false;
  try{out.replaceChildren(resultCard(await lookup($("provider").value,$("lookup-type").value,$("lookup-value").value)));await loadActivity();}
  catch(e){out.textContent=e.message;}
};
function batchLookup(r){
  const choices=[],list=elem("div",null,"batch"),out=elem("div");
  const services={sha256:["virustotal","malwarebazaar"],url:["urlhaus"],ip:["abuseipdb"],domain:["urlscan"]};
  for(const i of r.iocs){
    if(i.type==="url"&&/[?@#]/.test(i.value))continue;
    for(const provider of services[i.type]||[]){
      const box=elem("input");box.type="checkbox";
      choices.push({provider,i,box});
      list.append(put(elem("label",null,"check"),box,elem("span",provider+" · "+i.display)));
    }
  }
  const submit=button("Approve & query selected",async()=>{
    const chosen=choices.filter(x=>x.box.checked);
    if(!chosen.length||new Set(chosen.map(x=>x.provider)).size!==chosen.length){
      out.textContent="Select one indicator per chosen provider.";return;
    }
    submit.disabled=true;clear(out);
    try{
      for(const {provider,i,box} of chosen){
        box.checked=false;
        try{out.append(resultCard(await lookup(provider,i.type,i.value)));}
        catch(e){out.append(elem("p",e.message));}
      }
      out.append(elem("p","Click Refresh local matches below to update the case score."));
    }finally{submit.disabled=false;await loadActivity();}
  });
  return panel("Optional external checks",elem("p","Choose up to one per provider. Approval sends selected values to those services. Exclude confidential values and tokenized paths.","muted"),list,submit,out);
}
function renderAssessment(node,r){
  const a=r.review,c=r.classifier; secondCase(node,a?.second_check);
  if(!a){if(c)node.append(panel("Experimental classifier",pairs(c)));return;}
  const card=panel("Analyst triage");
  card.append(elem("h3",a.route,a.score>=75?"critical":a.score>=50?"high":a.reasons.length?"medium":""));
  for(const reason of a.reasons)card.append(elem("div",reason,"review-reason"));
  if(c){
    card.append(elem("h3",c.prediction||"Classifier details"),pairs(c));
  }else card.append(elem("p","No classifier result recorded for this analysis.","muted"));
  if(a.checks.length){
    card.append(elem("h3","Context checks"));
    for(const check of a.checks)card.append(elem("p",check,"review-reason"));
  }
  card.append(elem("p","Guidance only. Review labels and language patterns add no risk points. Standard triage does not establish safety.","small muted"));
  node.append(card);
}
let activeReviews=[];
function drawReview(){
  const filter=$("review-filter").value;
  const matches=activeReviews.filter(x=>filter==="All active"||(filter==="V5 flags"&&x.v5_flag)||(filter==="V5 incomplete"&&x.v5_status==="Inconclusive")||(filter==="Added reviews"&&x.second_check?.extra)||filter===x.route||
    (filter==="Disagreements"&&x.conflict)||(filter==="Section differences"&&x.section_conflict)||(filter==="Model differences"&&x.model_conflict)||(filter==="Near boundary"&&x.near_boundary));
  const grouped=$("group").checked;
  const rows=matches.filter(x=>!grouped||!x.representative||x.representative===x.id);
  $("group-count").textContent=rows.length+" rows · "+matches.length+" matching cases. Counts above include all copies.";
  $("review-table").replaceChildren(rows.length?table(["Investigation","Score","SVM pattern","Review reason"],rows.map(x=>[
    put(elem("div"),button(x.subject||"(no subject)",()=>openCase(x.id),"case-link"),elem("div",x.route+(grouped&&x.copies>1?" · "+x.copies+" copies":""),"muted small")),
    riskTag(x.score),x.prediction||"Unavailable",x.reasons.join(" · ")||"Standard checks"
  ])):elem("p","No active cases match this view.","empty"));
}
async function loadReview(){
  try{
    const d=await api("/api/review");activeReviews=d.rows;
    $("model-health").textContent=d.model+" · "+d.secondary+(d.unreadable?" • Warning — "+d.unreadable+" unreadable case(s) excluded. Run the local integrity check.":"");
    $("review-stats").replaceChildren(...[["Priority",x=>x.score>=50],["Manual",x=>x.route==="Manual review"],["Rules vs SVM",x=>x.conflict],["Section differences",x=>x.section_conflict],["Model differences",x=>x.model_conflict],["SVM results",x=>x.svm]].map(([label,f])=>put(elem("div",null,"stat"),elem("div",label,"stat-label"),elem("div",activeReviews.filter(f).length,"stat-value"))));
    drawReview();
  }catch(e){activeReviews=[];clear($("review-stats"));clear($("review-table"));$("model-health").textContent=e.message;}
}
$("review-filter").addEventListener("change",drawReview);
$("review-refresh").addEventListener("click",loadReview);

function renderSections(node,r){
  const s=r.sections;
  if(!s){
    node.append(panel("Section analysis",elem("p","No section results recorded. Upload the original as a new case to run the new checks.","muted")));
    return;
  }
  const card=panel("Section analysis",elem("p",s.secondary,"muted"));
  if(r.coverage.section_input_limited||s.primary_gap)
    card.append(elem("p","Partial coverage. The sampled ending may differ from the actual end.","medium"));
  for(const tip of Object.values(s.advice))card.append(elem("p",tip,"review-reason"));
  function result(value,margin){
    if(value==null)return "—";
    return put(elem("div"),elem("strong",value?"Suspicious pattern":"Legitimate pattern",value?"medium":""),
      elem("div","Margin "+margin,"small muted"));
  }
  if(s.rows.length)card.append(table(["Section","Primary SVM","Combined SVM","Comparison"],s.rows.map(x=>[
    x.section,result(x.primary,x.margin),result(x.secondary,x.secondary_margin),
    x.primary==null||x.secondary==null?"Unavailable":x.primary===x.secondary?"Agree":"Differ"
  ])));
  else card.append(elem("p","No section scores available.","muted"));
  card.append(elem("p","Sampled windows can overlap. Subject and quoted sections are informational. Each margin belongs to its own model. No score is added.","small muted"));
  node.append(card);
}

$("group").addEventListener("change",drawReview);
$("to-review").onclick=()=>showPage("review");
const requestJSON=(path,method,data)=>api(path,{method,headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});
function choose(values,value){
  const select=elem("select");
  values.forEach(v=>{const o=elem("option",v.replaceAll("_"," "));o.value=v;select.append(o)});
  select.value=value;
  return select;
}
function decisionLine(r){
  return elem("p",["Analyst decision",r.decision.label,...r.decision.tags].join(" · "),"review-reason");
}
function decisionControls(node,r){
  const label=choose(["unreviewed","legitimate","phishing","uncertain"],r.decision.label);
  const tags=elem("input"),out=elem("p");
  tags.value=r.decision.tags.join(", ");tags.maxLength=320;
  const save=button("Record decision",async()=>{
    save.disabled=true;
    try{
      const decision=await requestJSON("/api/cases/"+r.id+"/decision","PUT",{label:label.value,tags:tags.value});
      r.decision=decision;out.textContent="Saved · "+[decision.label,...decision.tags].join(" · ");
      const fresh=await api("/api/cases/"+r.id);
      if(currentCase?.id===r.id){currentCase=fresh;timeline.replaceChildren(events(fresh));}
    }catch(e){out.textContent=e.message}finally{save.disabled=false}
  },"primary");
  const events=data=>table(["Time","Action","Record"],data.timeline.map(x=>[new Date(x.created).toLocaleString(),actionName(x.event),eventDetail(x)]));
  const timeline=put(elem("div"),events(r));
  node.append(panel("Analyst decision",elem("p","Labels are local feedback. They never change the score or automatically train a model.","muted"),
    put(elem("div",null,"stack"),put(elem("label","Classification"),label),put(elem("label","Tags · comma separated, up to eight"),tags),save,out)),
    panel("Case timeline · latest 50",timeline));
  if(r.evidence && !r.evidence.converted_or_extracted){
    const deep=elem("input"),notice=elem("p");deep.type="checkbox";
    const run=button("Reanalyze as new case",async()=>{
      if(!confirm("Create a separate investigation from the verified email? Save any edits before continuing."))return;
      run.disabled=true;notice.textContent="Checking evidence and analyzing…";
      try{
        const result=await requestJSON("/api/cases/"+r.id+"/reanalyze?deep="+deep.checked,"POST",{});
        notice.textContent="New investigation created.";
        if(currentCase?.id===r.id)await openCase(result.id);
      }catch(e){notice.textContent=e.message}
      finally{run.disabled=false}
    });
    node.append(panel("Reanalyze preserved message",elem("p","Keep this investigation unchanged. A new case starts without decisions or notes. No external lookups.","muted"),put(elem("label",null,"check"),deep,elem("span","Use optional local scanners")),run,notice));
  }
  if(r.copies.length)node.append(panel("Same message hash · up to 50 other cases",...r.copies.map(id=>button(id.slice(0,8),()=>openCase(id),"case-link"))));
}
let selected=new Set();
function pick(c){
  const box=elem("input");box.type="checkbox";
  box.onchange=()=>{if(box.checked)selected.add(c.id);else selected.delete(c.id);$("picked").textContent=selected.size+" selected"};
  box.title="Select "+(c.subject||c.id);return box;
}
function batchControls(){
  selected=new Set();
  const count=elem("span","0 selected");count.id="picked";
  const choice=choose(["investigating","resolved","false_positive","open"],"investigating");
  const out=elem("span");
  const apply=button("Update status",async()=>{
    const ids=[...selected],status=choice.value;
    if(!ids.length||ids.length>50){out.textContent="Select 1–50 cases.";return}
    if(!confirm("Set "+ids.length+" selected cases to "+status+"?"))return;
    apply.disabled=true;
    try{await requestJSON("/api/bulk-status","POST",{ids,status});await refreshCases()}
    catch(e){out.textContent=e.message}finally{apply.disabled=false}
  });
  $("bulk").replaceChildren(count,choice,apply,out);
}
async function loadDesk(){
  try{
    const d=await api("/api/desk");
    $("pulse").textContent=d.duplicates+" repeat messages across all cases · Includes reanalysis";
    const chart=elem("div",null,"spark");
    const peak=Math.max(1,...d.days.map(x=>x.total));
    for(const day of d.days){
      const meter=elem("progress");meter.max=peak;meter.value=day.total;
      const tile=button(day.day.slice(5),()=>{$("pulse").textContent=day.day+" UTC · "+day.total+" analyzed · "+day.priority+" scored 50 or higher"},"day");
      tile.append(meter,elem("strong",day.total));chart.append(tile);
    }
    $("trend").replaceChildren(panel("Analysis volume · last seven active days",d.days.length?chart:elem("p","Analyze an email to start the chart.","muted")));
    $("models").replaceChildren(secondPanel(),panel("Local classifiers",pairs({primary:d.primary,secondary:d.secondary}),
      elem("p","Models compare language patterns. Both can produce false alarms and misses. Neither contributes risk points.","muted")),
      panel("Analyst feedback",pairs(Object.fromEntries(["legitimate","phishing","uncertain","unreviewed"].map(k=>[k,d.labels[k]||0]))),
      elem("p","One decision per case. Unreviewed includes cases without a decision. Repeat uploads count separately.","muted"),
      table(["Frequent tags","Cases"],d.tags)),
      panel("Offline training",trainingPreview(),elem("p","After reviewing at least ten distinct messages per class, use the command below in your project directory. It trains a separate experimental model and leaves the installed models unchanged."),
      elem("pre","./.venv/bin/python -m mailevidence.lab","output"),elem("p","Keep experiments private. Vocabulary can contain personal information.","muted")));
  }catch(e){$("pulse").textContent=$("models").textContent=e.message}
}
showPage("overview");

function actionName(key){
  return ({case_updated:"Status or notes saved",decision:"Analyst decision",ingested:"Received",intel_refresh:"Intelligence refreshed"})[key]||key;
}
function eventDetail(event){
  if(event.event==="ingested")return "Evidence preserved";
  if(event.event==="decision"){
    try{
      const d=JSON.parse(event.detail);
      return [d.label,...d.tags].join("  ·  ");
    }catch{return "Decision details unavailable"}
  }
  if(event.event==="intel_refresh")return "Score "+event.detail+"/100";
  return String(event.detail).replaceAll("_"," ");
}
function trainingPreview(){
  const result=elem("div");
  const check=button("Check eligible examples",async()=>{
    check.disabled=true;result.textContent="Checking labels locally…";
    try{
      const d=await api("/api/training-summary");
      result.replaceChildren(pairs(d),elem("strong",Math.min(d.legitimate,d.phishing)<10?"More reviewed examples needed":d.legitimate+d.phishing>10000?"Above the 10,000 example limit":"Minimum class counts met"));
    }catch(e){result.textContent=e.message}
    finally{check.disabled=false}
  });
  return put(elem("div"),elem("p","The local experiment excludes bundled samples, messages ever tagged simulation and conflicting labels. Matching text counts once. This check does not train a model.","muted"),check,result);
}
function relationshipMap(groups){
  if(!groups.length)return elem("p","No shared indicators recorded.","muted");
  const view=elem("div",null,"network"),select=elem("select");
  select.title="Shared indicator";
  groups.forEach((g,i)=>{const o=elem("option",g.type+" · "+g.display);o.value=i;select.append(o)});
  function draw(){
    const g=groups[Number(select.value)||0];
    const hub=put(elem("div",null,"center-node"),elem("strong",g.display),elem("div",groupSize(g)+" · Peak score "+g.peak+"/100"));
    const leaves=elem("div",null,"leaves");
    for(const id of g.ids)leaves.append(button(id.slice(0,8),()=>openCase(id),"secondary leaf"));
    view.replaceChildren(hub,leaves);
  }
  select.onchange=draw;draw();
  return put(elem("div"),put(elem("label","Explore linked cases"),select),view);
}

function groupSize(g){return g.cases+" linked cases"+(Number.isInteger(g.messages)?" · "+g.messages+" distinct message"+(g.messages===1?"":"s"):"")}

function secondPanel(){
 const host=panel("Second check",elem("p","Reading local evaluation…","muted"));
 api("/api/second-check").then(d=>{
   host.lastChild.remove();
   if(!d.ready){host.append(elem("p","Model unavailable. Primary checks continue.","high"));return;}
   const sets=d.report.groups, pick=elem("select"), body=elem("div");
   pick.setAttribute("aria-label","Evaluation group");
   for(const key of Object.keys(sets))pick.append(new Option(key,key));
   function draw(){
     const group=sets[pick.value], base=group.SVM, next=group["Second check"];
     const tiles=elem("div",null,"me4tiles");
     for(const [title,value] of [["Messages",next.n],["Extra reviews",next.added],["More threats caught",next.recovered],["Extra false alarms",next.false_alarms-base.false_alarms]]){
       tiles.append(put(elem("div"),elem("span",title,"muted"),elem("strong",value)));
     }
     const percent=v=>v==null?"—":v.toFixed(2)+"%";
     const rows=Object.entries(group).map(([name,m])=>{
       const bar=elem("progress");bar.max=100;bar.value=m.accuracy_pct;bar.setAttribute("aria-label",name+" accuracy");
       return [name,put(elem("div",null,"me4meter"),bar,elem("span",percent(m.accuracy_pct))),percent(m.recall_pct),percent(m.precision_pct),m.misses,m.false_alarms];
     });
     body.replaceChildren(tiles,table(["Method","Accuracy","Recall","Precision","Missed","False alarms"],rows),
       elem("p",next.phishing+" phishing · "+(next.n-next.phishing)+" legitimate · "+(next.phishing?"Warnings count as positive predictions.":"This group measures false alarms only."),"muted"));
   }
   pick.onchange=draw;draw();
   host.append(elem("p","Local review assistant · "+d.version,"small"),elem("p","Existing SVM warnings stay visible. Additional warnings require a forensic signal. Scores stay unchanged."),
    put(elem("label"),elem("span","PhishPLENS evaluation group"),pick),body,
    elem("p","Research results on previously used sources. Each source was held out in turn. The refitted model has no independent inbox accuracy estimate. MiniLM and character models are benchmarks only.","muted small"),
    elem("p","MiniLM · "+d.report.semantic,"small"));
 }).catch(()=>host.replaceChildren(elem("p","Evaluation unavailable. Check the server log.")));
 return host;
}
function secondCase(node,x){
 if(!x)return;
 const p=panel("Second check",elem("strong",x.state,x.extra?"high":""));
 if(x.signals?.length)p.append(elem("p","Signals observed · "+x.signals.map(v=>v.replaceAll("_"," ")).join(" " + "·" + " ")));
 if(x.version)p.append(elem("p","SVM "+(x.primary?"flagged":"below cutoff")+" · Forensic classifier "+(x.auxiliary?"flagged":"below cutoff")+" · "+x.version,"small muted"));
 p.append(elem("p",x.extra?"Check the sender and destination independently before acting. This advisory adds no risk points.":"This assessment uses stored findings. Missing warnings do not establish safety.","muted"));
 node.append(p);
}
