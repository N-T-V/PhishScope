"""One bounded CPU inference per requested case. No email content is written."""
import re,json,hashlib,sys,math
from pathlib import Path
from .v5 import HOME
from .service import SVM_HASH
import numpy as np
ROOT=Path.home()/'MailEvidence-Datasets'
repo='Horizon-Labs/phishing-scam-detector-base'
revision='a2fb6db407da057a977e2c669e31c11184120f0f'
cache=ROOT/'transformer-lab'/revision
manifest={
'config.json':(2068,'99b40411e6748ebc586843956cd36377fc928f2d743395f136a9a15ce464daa9'),
'tokenizer.json':(34363286,'e7322a5d841fcfe921a2457104f85e5bfd2fbb03cdbbe495ce6c04365b9f670a'),
'onnx/model_quantized.onnx':(641128988,'93b2e8e547770b940bba9776dc9139fcacc02c98589bf32eb181025cc76509e0')}
def encoder(folder):
    if json.loads((folder/'config.json').read_bytes())['id2label']!={'0':'legitimate','1':'spam','2':'fraud'}:
        raise ValueError('Unexpected model labels')
    tokenizer=Tokenizer.from_file(str(folder/'tokenizer.json'))
    tokenizer.no_padding()
    tokenizer.no_truncation()
    opts=ort.SessionOptions()
    opts.intra_op_num_threads=2
    opts.inter_op_num_threads=1
    session=ort.InferenceSession(str(folder/'model_quantized.onnx'),opts,providers=['CPUExecutionProvider'])
    def predict(text):
        ids=tokenizer.encode(text).ids
        if len(ids)>256:ids=ids[:144]+ids[-112:]
        a=np.array([ids],dtype=np.int64)
        inputs=dict(input_ids=a,attention_mask=np.ones_like(a),token_type_ids=np.zeros_like(a))
        logits=session.run(None,{v.name:inputs[v.name] for v in session.get_inputs()})[0]
        if logits.shape!=(1,3) or not np.isfinite(logits).all():raise ValueError('Invalid model output')
        p=np.exp(logits[0].astype(float)-logits.max())
        return (p/p.sum()).tolist()
    return predict
from urllib.parse import urlsplit,unquote
from email.utils import parseaddr

def vector(r):
    m=r['message']
    host=parseaddr(m['from'])[1].lower().partition('@')[2].strip('.')
    text=m['body_excerpt']
    base=[min(len(text),6000),len(text.split()),len(m['subject']),text.count('!'),text.count('?'),
          len(r['attachments']),r['risk']['score'],r.get('classifier',{}).get('margin',0)]
    urls=[]
    for link in r['links']:
        try:
            u=urlsplit(link['url'])
            h=(u.hostname or '').lower().strip('.')
        except ValueError:continue
        if not h or u.scheme not in ('http','https'):continue
        # Compare host boundaries only. No registrability or ownership assumption.
        related=bool(host and (h==host or h.endswith('.'+host) or host.endswith('.'+h)))
        path=unquote(u.path+'?'+u.query).casefold()
        urls.append((h,[related,u.scheme=='http',len(h),h.count('.'),h.count('-'),
                       sum(x.isdigit() for x in h),len(u.path),u.path.count('/'),len(u.query),
                       u.query.count('='),path.count('http'),len(u.fragment),
                       'html:anchor' in link['source'],'html:img' in link['source'],
                       'xn--' in h, bool(re.search('login|verify|password|account|secure|zalog|hasło|konto|potwierd',path)),
                       bool(re.search('unsubscribe|preferences|wypisz|rezygn',path))]))
    a=np.array([x for _,x in urls] or [[0]*17],dtype=float)
    return base+[len(urls),len(set(h for h,_ in urls)),len(urls)/max(1,len(text.split()))]+a.mean(0).tolist()+a.max(0).tolist()

def load_encoder(runtime):
    global ort,Tokenizer
    for k,(size,h) in manifest.items():
        path=cache/Path(k).name
        if path.is_symlink() or path.stat().st_size!=size:raise ValueError('Transformer cache mismatch')
        with path.open('rb') as f:
            if hashlib.file_digest(f,'sha256').hexdigest()!=h:raise ValueError('Transformer checksum')
    sys.path.insert(0,str(runtime/'deps'))
    import onnxruntime as ort
    from tokenizers import Tokenizer
    return encoder(cache)

def features(r,p):
    if len(p)!=3 or not all(0<=v<=1 for v in p) or abs(sum(p)-1)>1e-5:raise ValueError('Invalid transformer result')
    c=r.get('classifier') or {}
    if c.get('model')!='Linear SVM · '+SVM_HASH[:12] or not math.isfinite(c['margin']):raise ValueError('Missing SVM')
    flags={f['code'] for f in r['findings']}
    groups=['reply_domain display_impersonation lookalike_domain','credential_request pressured_action secret_solicitation',
            'link_mismatch alternate_link_label','office_macro executable_attachment archive_executable',
            'payment_change payment_request','embedded_form credential_form','urgency']
    return vector(r)+[float(bool(flags.intersection(g.split()))) for g in groups]+list(p)

def apply(head,x):
    v=np.asarray(x,float)
    if v.shape!=(55,) or not np.isfinite(v).all():raise ValueError('Feature mismatch')
    z=np.clip((v-head['mean'])/head['scale'],-4,4)
    s=float(z@head['coef']+head['bias'])
    a,b=head['cal']
    if not math.isfinite(a*s+b):raise ValueError('Invalid output')
    return 1/(1+math.exp(-max(-40,min(40,a*s+b))))

def score(head,r,encode):
    text=r['message']['body_excerpt'][:6000]
    if not text.strip():raise ValueError('Empty')
    p=encode(text)
    value=apply(head,features(r,p))
    return dict(label='Phishing pattern' if value>=.65 else 'Uncertain' if value>=.35 else 'Lower model signal',
        text=['Legitimate pattern','Spam pattern','Fraud pattern'][int(np.argmax(p))],
        flag=bool(value>=.65 or p[2]>=.8),uncertain=bool(.35<=value<.65 or p[1]>=.5))

if __name__=='__main__':
    from .v5pin import PIN
    blob=(HOME/'head.json').read_bytes()
    if hashlib.sha256(blob).hexdigest()!=PIN:raise ValueError('Weights changed')
    print(json.dumps(score(json.loads(blob),json.load(sys.stdin),load_encoder(HOME))))
