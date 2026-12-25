import json, math, hashlib
from .config import DATA_DIR
codes='reply_domain display_impersonation lookalike_domain multiple_from link_mismatch ip_url url_userinfo shortener credential_form embedded_form credential_request payment_change executable_attachment file_type_mismatch double_extension archive_executable encrypted_archive'.split()
PIN='bad949bc7d35372f32d712818cb49add8522bc08de67345db25cbdc382bffabb'
NAME='review4-bad949bc7d35372f.json'
def load():
    try:
        p=DATA_DIR/NAME
        if p.is_symlink() or p.stat().st_size>500000:return None
        data=p.read_bytes()
        if hashlib.sha256(data).hexdigest()!=PIN:return None
        model=json.loads(data)
        from .service import SVM_HASH
        if model['primary']==SVM_HASH and model['features']==codes and len(model['weights'])==len(codes)+2 and all(math.isfinite(x) for x in model['weights']):
            return model
    except (OSError,ValueError,TypeError,KeyError):pass

def decide(r,model):
    c=r.get('classifier') or {}
    margin=c.get('margin')
    if not model:return dict(state='Second check unavailable',extra=False)
    if c.get('model')!='Linear SVM · '+model['primary'][:12] or type(margin) not in (float,int) or not math.isfinite(margin):
        return dict(state='No compatible SVM result',extra=False)
    flags={x.get('code') for x in r.get('findings',[]) if isinstance(x,dict)}
    w=model['weights']
    hits=[code for code in codes if code in flags]
    value=w[0]+w[1]*max(-5,min(5,margin))+sum(v for k,v in zip(codes,w[2:]) if k in flags)
    primary=margin>0 or c.get('prediction')=='Phishing / spam / scam pattern'
    extra=bool(not primary and hits and value>0)
    return dict(state='Added review' if extra else 'SVM warning retained' if primary else 'No additional warning',
                primary=primary,auxiliary=value>0,extra=extra,signals=hits,version=PIN[:12])

def assess_extra(r):
    return decide(r,load())
def dashboard():
    model=load()
    return dict(version=PIN[:12],ready=bool(model),report=model['report'] if model else None)
