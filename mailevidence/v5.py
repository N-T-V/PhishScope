"""Read-only case assessment. V4 routes and evidence stay authoritative."""
from .config import DATA_DIR
import hashlib,json,subprocess,sys,threading,os
from pathlib import Path
from .review import assess
HOME=DATA_DIR/'v5-preview-1'
gate=threading.Lock()

def interpret(r,signals=None):
    decision=assess(r)
    flags={f['code'] for f in r.get('findings',[])}
    gaps=[]
    reasons=[]
    risk=r['risk']['score']
    strong='clamav_match' in flags
    if strong:reasons.append('ClamAV recorded a detection. Confirm the signature and isolate the attachment.')
    if 'intelligence_hit' in flags:reasons.append('A saved reputation match needs a freshness and source check.')
    if flags & {'link_mismatch','alternate_link_label','url_userinfo','lookalike_domain'}:
        reasons.append('Compare the sender and link domains through a known channel.')
    if flags & {'auth_spf','auth_dkim','auth_dmarc'}:
        reasons.append('Authentication failure reported in headers. Confirm with the receiving gateway.')
    if flags & {'qr_present','yara_match','office_macro','pdf_action','archive_executable','executable_attachment'}:
        reasons.append('Inspect the attachment findings and any decoded QR destination.')
    cov=r.get('coverage',{})
    if any(cov.get(k) for k in ('part_limit','attachment_limit','section_input_limited','scan_gaps','deep_budget_exhausted')):
        gaps.append('Some content or scanner checks were incomplete.')
    if r.get('attachments') and cov.get('mode')!='deep-static':
        gaps.append('Deep attachment analysis was not requested.')
    if not r.get('message',{}).get('body_excerpt','').strip():gaps.append('No readable excerpt.')
    if decision['route']!='Standard triage':reasons.append('Existing guidance — '+decision['route'])
    if not decision['svm']:gaps.append('Primary classifier unavailable for this case.')
    if signals:
        reasons.append('Experimental classifier — '+signals['label'])
        reasons.append('Local text model — '+signals['text'])
    if strong or risk>=50:status='Priority review'
    elif decision['route']!='Standard triage' or risk>=25 or 'intelligence_hit' in flags:status='Manual review'
    elif signals and signals['flag']:status='Additional review suggested'
    elif gaps or not signals:status='Inconclusive'
    elif signals['uncertain']:status='Manual review'
    else:status='No additional warning'
    return dict(status=status,reasons=reasons,gaps=gaps,model=signals is not None,
        note='Experimental guidance only. A low score cannot establish safety. Existing alerts and case status are unchanged.')

def check(r):
    try:
        if not gate.acquire(blocking=False):raise RuntimeError('busy')
        try:
            env=dict(os.environ,OPENBLAS_NUM_THREADS='1',OMP_NUM_THREADS='1',TOKENIZERS_PARALLELISM='false')
            p=subprocess.run([sys.executable,'-B','-m','mailevidence.v5run'],input=json.dumps(r).encode(),
                cwd=Path(__file__).resolve().parent.parent,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                env=env,timeout=60,check=True)
            return interpret(r,json.loads(p.stdout))
        finally:gate.release()
    except Exception:
        result=interpret(r)
        result['gaps'].append('Local model busy, unavailable or incompatible. Retry or check the preview installation.')
        return result
