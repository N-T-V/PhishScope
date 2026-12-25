"""Evidence snapshots for analyst use. Never resolve or block a message."""
import json,re
from . import worker5
from .review import assess
from .lab import FIXTURES

def historical(store,r):
    digest=r['hashes']['sha256']
    if digest in FIXTURES:return False
    urls={i['value'] for i in r['iocs'] if i['type']=='url'}
    hashes={a.get('hashes',{}).get('sha256') for a in r.get('attachments',[])}-{None,''}
    hashes.add(digest)
    with store.connect() as db:
        for typ,values in [('sha256',hashes),('url',urls)]:
            if not values:continue
            params=sorted(values)[:300]
            query="""SELECT DISTINCT c.id,c.sha256 FROM cases c INNER JOIN indicators i ON c.id=i.case_id
                     WHERE i.type=? AND i.value IN ("""+','.join('?' for _ in params)+""")
                     AND c.id<>? ORDER BY c.created DESC LIMIT 100"""
            for row in db.execute(query,[typ,*params,r.get('id','')]):
                if row['sha256'] in FIXTURES:continue
                decisions=[json.loads(d[0]) for d in db.execute("SELECT detail FROM audit WHERE case_id=? AND event='decision' ORDER BY id DESC",(row['id'],))]
                if decisions and decisions[0].get('label')=='phishing' and not any('simulation' in [str(t).lower().strip() for t in d.get('tags',[])] for d in decisions):
                    return True
    return False

def decide(r,model,history=False):
    f={v['code'] for v in r['findings']}
    a=assess(r)
    reasons=[];gaps=[]
    cov=r.get('coverage',{})
    auth=r.get('dkim_verification',{}).get('status')
    if auth=='fail':reasons.append('Current DKIM check failed. Modification or key rotation is possible.')
    if auth=='pass':reasons.append('Current DKIM check passed. Review signing domain alignment separately.')
    if auth in ('unavailable','error'):gaps.append('Requested DKIM check did not complete.')
    if f & {'auth_spf','auth_dkim','auth_dmarc'}:
        reasons.append('Headers report authentication failures. Confirm through the receiving gateway.')
    if f & {'reply_domain','display_impersonation','lookalike_domain'}:reasons.append('Sender identity or reply address needs verification.')
    if f & {'link_mismatch','alternate_link_label','url_userinfo','unusual_target'}:reasons.append('A link label or destination needs verification.')
    if 'intelligence_hit' in f:reasons.append('Stored threat intelligence flagged an indicator. Confirm its source and freshness.')
    if cov.get('expired_intelligence'):gaps.append('Expired reputation records were excluded.')
    if history:reasons.append('A URL or file hash matches an earlier analyst-labelled phishing case. Shared services can cause matches.')
    if 'clamav_match' in f:reasons.append('ClamAV recorded a detection. Isolate the attachment and verify the signature.')
    if f & {'office_macro','archive_executable','executable_attachment','pdf_action','double_extension','yara_match'}:
        reasons.append('Inspect attachment findings before taking any action.')
    qr=any(x.get('qr_codes') for x in r.get('attachments',[]))
    ocr=any(re.search(r'\b(?:verify|confirm|reset|unlock|potwierdź|zweryfikuj)\b.{0,55}\b(?:account|password|identity|konto|hasło)\b',
        str(x.get('extracted_text',''))[:16000],re.I|re.S) for x in r.get('attachments',[]))
    if qr:reasons.append('A QR code was decoded. Check its destination without opening it.')
    if ocr:reasons.append('Extracted document or image text requests an account or credential action.')
    if any(cov.get(k) for k in ('part_limit','attachment_limit','section_input_limited','scan_gaps','deep_budget_exhausted')):
        gaps.append('One or more extraction or scanner checks were incomplete.')
    if r.get('attachments') and cov.get('mode')!='deep-static':gaps.append('Deep attachment scanning was not requested.')
    if model:
        reasons.append('Combined classifier — '+model['label']+'. Transformer — '+model['text']+'.')
    else:gaps.append('No compatible local prediction. Earlier rule and review checks remain active.')
    if a['reasons']:reasons.extend(a['reasons'])
    if a['route']=='Priority review' or 'clamav_match' in f:
        verdict='Priority review'
    elif a['route']=='Manual review' or history or ocr or 'intelligence_hit' in f or (qr and auth=='fail') or (model and model['flag']):
        verdict='Manual review'
    elif gaps or not model:verdict='Inconclusive'
    elif model['uncertain']:verdict='Manual review'
    else:verdict='No additional warning'
    return dict(verdict=verdict,model_available=bool(model),model_flag=bool(model and model['flag']),
                reasons=list(dict.fromkeys(reasons)),gaps=gaps,history_match=history,
                note='Advisory assessment at analysis time. No additional warning does not establish safety.')

def attach(store,r):
    try:
        try:history=historical(store,r)
        except Exception:history=None
        try:
            model=worker5.infer(r) if assess(r)['svm'] and r['message']['body_excerpt'].strip() else None
        except Exception:model=None
        v=decide(r,model,bool(history))
        if history is None:
            v['gaps'].append('History could not be compared.')
            if v['verdict']=='No additional warning':v['verdict']='Inconclusive'
        r['v5']=v
    except Exception:
        r['v5']=dict(verdict='Inconclusive',model_available=False,model_flag=False,history_match=False,reasons=[],
            gaps=['V5 incomplete. Review existing findings.'],note='No automatic action.')
    r['review']=assess(r)
