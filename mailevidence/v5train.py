"""Local non-commercial research only. No deployment. Run in MailEvidence 4."""
import os,sys,re,json,tempfile,hashlib,unicodedata,random,subprocess,shutil,signal
from email.parser import BytesParser
from email import policy
from html.parser import HTMLParser
from pathlib import Path
from collections import Counter
os.umask(0o077)
for name in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS'):
    os.environ[name]='1'
sys.path.insert(0,str(Path.cwd()))
import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.svm import LinearSVC
from mailevidence.service import _local_svm
from mailevidence.config import DATA_DIR,MAX_EMAIL
from mailevidence.engine import analyze_email
ROOT=Path.home()/'MailEvidence-Datasets'
root=ROOT/'full-email'
labels=['legitimate','phishing']
def metrics(y,p):
    tp=int(sum((y==1)&p));fp=int(sum((y==0)&p));fn=int(sum((y==1)&~p))
    def pct(n,d):return round(100*n/d,2) if d else None
    return dict(accuracy_pct=pct(len(y)-fp-fn,len(y)),recall_pct=pct(tp,tp+fn),
                precision_pct=pct(tp,tp+fp),false_alarms=fp,misses=fn)
# PhishPLENS, A. Rząca, W. Matuszyński, Ł. Faber, K. Faber.
# doi:10.5281/zenodo.23579138, CC BY 4.0. Local binary subset only.
import csv,io,zipfile
from pathlib import PurePosixPath
from collections import defaultdict
audit={}
def cached():
    cache=root/'cache-23579138'
    meta=json.loads((cache/'record.json').read_bytes())
    if str(meta['id'])!='23579138':raise ValueError('Unexpected record')
    entry=next((f for f in meta['files'] if f['key']=='PhishPLENS.zip'),None)
    if not entry or int(entry['size'])!=13148767:raise ValueError('Unexpected metadata')
    alg,h=entry['checksum'].split(':')
    if alg not in ('md5','sha256','sha512') or not re.fullmatch('[a-f0-9]+',h):raise ValueError('Bad checksum metadata')
    for p in [cache/(h+'.zip'),Path.home()/'Downloads'/'PhishPLENS.zip']:
        if p.is_file() and p.stat().st_size==13148767:
            if hashlib.new(alg,p.read_bytes(),usedforsecurity=False).hexdigest()==h:
                print('Verified cached ZIP. No download needed.')
                return p
    raise ValueError('No matching verified ZIP found in cache or Downloads.')
def parts(name):
    s=unicodedata.normalize('NFC',name.strip()).replace(chr(92),'/').casefold()
    return tuple(x for x in PurePosixPath(s).parts if x not in ('/','.'))
def read_table(data):
    s=data.decode('utf-8-sig') if not data.startswith((b'\xff\xfe',b'\xfe\xff')) else data.decode('utf-16')
    for sep in [',',';','\t','|']:
        reader=csv.DictReader(io.StringIO(s,newline=''),delimiter=sep)
        reader.fieldnames=[k.strip().casefold() for k in (reader.fieldnames or [])]
        if {'file','classification'}<=set(reader.fieldnames):
            return list(reader)
    raise ValueError('Missing file or classification column')
def label(value):
    k=' '.join((value or '').casefold().split())
    return {'phish':1,'phishing':1,'legitimate':0,'legit':0,'ham':0,'benign':0,'normal':0,'spam':2}.get(k)
def resolve(z):
    files=defaultdict(list)
    csvs=[]
    for info in z.infolist():
        path=parts(info.filename)
        if not path or '__macosx' in path or path[-1].startswith('._') or info.is_dir():continue
        if path[-1].endswith('.eml'):files[path].append(info)
        elif path[-1].endswith('.csv'):csvs.append((path,info))
    if sum(i.file_size for i in z.infolist())>600*1024**2:raise ValueError('Archive expansion limit')
    print('EML entries',sum(map(len,files.values())),'CSV files',len(csvs))
    index=defaultdict(list)
    for path in files:index[path[-1]].append(path)
    langs=defaultdict(set);refs=defaultdict(set);sources=defaultdict(set)
    blocked=set()
    stats=Counter()
    len_map={}
    for table,info in csvs:
        rows=read_table(z.read(info));len_map[table]=len(rows)
        summary=Counter()
        for row in rows:
            y=label(row.get('classification'))
            r=parts(row.get('file') or '')
            if not r or None in row:
                summary['malformed']+=1;continue
            if not r[-1].endswith('.eml'):r=r[:-1]+(r[-1]+'.eml',)
            candidates=index.get(r[-1],[])
            # Prefer explicit paths or paths relative to this particular CSV.
            exact={p for p in candidates if p==table[:-1]+r or (len(r)>1 and p==r)}
            if not exact and len(r)>1:
                exact={p for p in candidates if p[-len(r):]==r}
            if not exact and len(r)==1:
                exact={p for p in candidates if p[:len(table)-1]==table[:-1]}
                if not exact and len(candidates)==1:exact=set(candidates)
            if len(exact)!=1:
                summary['ambiguous' if candidates else 'missing']+=1
                if len(exact)>1:blocked.update(exact)
                continue
            path=next(iter(exact))
            lang=(row.get('language') or '').strip().casefold()
            langs[path].add('English' if lang in ('english','en','eng','angielski') else 'Polish' if lang in ('pl','pol','polish','polski') else 'other_or_unknown')
            refs[path].add(y);sources[path].add(table)
            summary[{0:'legitimate',1:'phishing',2:'spam',None:'unknown'}[y]]+=1
        print('CSV',len(rows),'rows',dict(summary))
        stats.update(summary)
    chosen=[]
    rejects=Counter()
    for p,entries in files.items():
        ys=refs[p]
        if len(entries)!=1 or p in blocked:rejects['ambiguous']+=len(entries)
        elif not ys:rejects['unmatched']+=1
        elif len(ys)>1 or None in ys:rejects['conflict_or_unknown']+=1
        elif 2 in ys:rejects['spam']+=1
        elif not 0<entries[0].file_size<=MAX_EMAIL:rejects['unsupported_size']+=1
        else:chosen.append((next(iter(ys)),entries[0]))
    counts={name:sum(y==i for y,_ in chosen) for i,name in enumerate(labels)}
    audit.update(csv_rows=dict(stats),excluded=dict(rejects),matched=counts)
    print('Excluded',dict(rejects))
    print('CSV-matched subset',counts)
    if min(counts.values())<10:raise ValueError('Too few verified pairs. No labels guessed.')
    return [(y,i,next(iter(langs[parts(i.filename)])) if len(langs[parts(i.filename)])==1 else "unknown",len_map[next(iter(sources[parts(i.filename)]))]) for y,i in chosen if len(sources[parts(i.filename)])==1]
def clean(t):
    return ' '.join(unicodedata.normalize('NFKC',t).casefold().split())[:6000]
def key(t):
    return hashlib.sha256(' '.join(re.sub(r'https?://\S+|www\.\S+|\S+@\S+|\d+',' ',t).split()).encode()).digest()
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold,cross_val_predict
from mailevidence import service,review,sections
from mailevidence.second_check import codes
from unittest.mock import patch
class Memory:
    root=DATA_DIR
    def save(self,r,*args,**kwargs):return r
from .v5run import load_encoder,features,apply
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import StratifiedKFold
from .v5 import HOME
def fit(x,y):
    def learn(x,y):
        sc=StandardScaler().fit(x)
        lr=LogisticRegression(max_iter=1000,class_weight='balanced').fit(sc.transform(x).clip(-4,4),y)
        return sc,lr
    oof=np.zeros(len(y))
    for a,b in StratifiedKFold(4,shuffle=True,random_state=104).split(x,y):
        sc,lr=learn(x[a],y[a])
        oof[b]=lr.decision_function(sc.transform(x[b]).clip(-4,4))
    cal=LogisticRegression().fit(oof[:,None],y)
    sc,lr=learn(x,y)
    return dict(mean=sc.mean_.tolist(),scale=sc.scale_.tolist(),coef=lr.coef_[0].tolist(),
                bias=float(lr.intercept_[0]),cal=[float(cal.coef_[0,0]),float(cal.intercept_[0])])

def stats(y,x,head):
    vals=np.array([apply(head,row) for row in x])
    p=(vals>=.65)|(x[:,-1]>=.8)
    out=metrics(y,p)
    out.update(n=len(y),phishing=int(y.sum()),false_alarm_pct=round(100*out['false_alarms']/sum(y==0).item(),2) if (y==0).any() else None,
               uncertain_nonalerts=int(sum(~p&((vals>=.35)|(x[:,-2]>=.5)))),
               brier_head_only=round(float(np.mean((vals-y)**2)),5))
    return out

def parse(raw):
    r,=service.ingest(Memory(),raw,'message.eml',deep=False,trusted_authserv=(),verify_dkim=False)
    return r,key(clean(r['message']['body_excerpt']))

def build(runtime):
    encode=load_encoder(runtime)
    groups=defaultdict(list)
    with zipfile.ZipFile(cached()) as z:
        for y,i,lang,g in resolve(z):
            r,k=parse(z.read(i))
            if clean(r['message']['body_excerpt']):groups[k].append((y,g,r,lang))
    rows=[v[0] for v in groups.values() if len({a[:2] for a in v})==1]
    if Counter(a[1] for a in rows)!={149:97,495:401,111:111}:raise ValueError('Reference groups changed')
    y,g=map(np.asarray,zip(*(a[:2] for a in rows)))
    if int(y.sum())!=363:raise ValueError('Reference labels changed')
    print('Encoding 609 full-message feature sets on CPU. The text encoder samples up to 256 tokens.')
    x=[]
    for i,(_,_,r,_) in enumerate(rows,1):
        x.append(features(r,encode(r['message']['body_excerpt'])))
        if i%50==0:print('Processed',i,flush=True)
    x=np.asarray(x)
    report={'scope':'Development. New model flags only. Prior SVM overlap possible. No inbox estimate. Uncertain nonalerts count as negative.'}
    mixed=g!=111
    for test in (149,495,111):
        fitmask=mixed&(g!=test)
        report[str(test)]=stats(y[g==test],x[g==test],fit(x[fitmask],y[fitmask]))
        print('Held out',test,report[str(test)])
    head=fit(x[mixed],y[mixed])
    head['blocked']=[k.hex() for k in groups]
    blob=json.dumps(head,allow_nan=False).encode()
    (runtime/'head.json').write_bytes(blob)
    (runtime/'validation.json').write_text(json.dumps(report,indent=2))
    print('Separate classifier trained. No live score changes.')
def independent():
    from .v5pin import PIN
    blob=(HOME/'head.json').read_bytes()
    if hashlib.sha256(blob).hexdigest()!=PIN:raise ValueError('Changed weights')
    head=json.loads(blob)
    blocked=set(head['blocked'])
    csv.field_size_limit(32*1024**2)
    with (ROOT/'raw'/'Balanced_Dataset.csv').open(encoding='utf-8-sig',newline='') as f:
        for row in csv.DictReader(f):blocked.add(key(clean(row['body'] or '')).hex())
    encode=load_encoder(HOME)
    sets=defaultdict(list)
    skipped=Counter()
    for y,name in enumerate(labels):
        folder=ROOT/'fresh-test'/name
        if folder.is_symlink():raise ValueError('Unexpected symlink')
        for p in sorted(folder.glob('*')):
            if p.suffix.lower()!='.eml':continue
            if p.is_symlink() or not p.is_file() or not 0<p.stat().st_size<=MAX_EMAIL:
                skipped['unsupported']+=1
                continue
            try:
                r,k=parse(p.read_bytes())
                if k.hex() in blocked or k==key(''):skipped['overlap_or_empty']+=1
                else:sets[k].append((y,p))
            except Exception:skipped['parse_error']+=1
    data=[]
    for k,v in sets.items():
        if len(set(a[0] for a in v))>1:skipped['conflicting']+=len(v);continue
        skipped['duplicate']+=len(v)-1
        y,p=v[0]
        r,k2=parse(p.read_bytes())
        if k!=k2:raise ValueError('Input changed')
        data.append((y,features(r,encode(r['message']['body_excerpt']))))
    print('Excluded',dict(skipped))
    if len(set(a[0] for a in data))<2:raise SystemExit('No usable separate two-class test. No accuracy claim.')
    y,x=map(np.array,zip(*data))
    print('Locked candidate only. Uncertain nonalerts count as negative.',stats(y,x,head))
if __name__=='__main__':
    if len(sys.argv)==2:build(Path(sys.argv[1]))
    else:independent()
