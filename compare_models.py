"""Local candidate study. Keep validation separate from both test sets."""
import os
for name in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "BLIS_NUM_THREADS"):
    os.environ[name] = "1"
import csv
import hashlib
import json
import re
import sqlite3
import tempfile
import time
import unicodedata
from contextlib import closing
from pathlib import Path
import numpy as np
import sklearn
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import classification_report, confusion_matrix

ROOT = Path.home() / "MailEvidence-Datasets"
EXPECTED = "c18127659164566291c18803cc7d4c5f"
LABELS = {"0.0": 0, "1.0": 1, "0": 0, "1": 1}
NAMES = ["safe", "phishing_spam_scam"]
MASK = re.compile(r"https?://\S+|www\.\S+|(?<![^\s@])[^\s@]+@[^\s@]+|\d+")
def digest(s):
    return hashlib.sha256(s.encode()).digest()

def prepare(db, stream):
    db.execute("CREATE TABLE docs(k BLOB PRIMARY KEY, part TEXT, y INT, body TEXT) WITHOUT ROWID")
    csv.field_size_limit(64 * 1024 * 1024)
    reader = csv.reader(stream, strict=True)
    if next(reader, None) != ["body", "label"]:
        raise ValueError("Unexpected CSV header")
    total = blank = truncated = 0
    for row in reader:
        total += 1
        if len(row) != 2 or row[1].strip() not in LABELS:
            raise ValueError(f"Unexpected fields or label at record {total}")
        y = LABELS[row[1].strip()]
        s = " ".join(unicodedata.normalize("NFKC", row[0]).casefold().split())
        if not s:
            blank += 1
            continue
        truncated += int(len(s)>6000)
        s = s[:6000]
        # Group similar templates, also ensuring identical model inputs stay together.
        bucket = int.from_bytes(digest(MASK.sub(" ", s))[:8], "big") % 100
        part = "train" if bucket < 70 else "validation" if bucket < 85 else "test"
        db.execute("""INSERT INTO docs VALUES(?,?,?,?) ON CONFLICT(k)
                    DO UPDATE SET y=-1 WHERE docs.y != excluded.y""", (digest(s),part,y,s))
        if total % 25000 == 0:
            print("Rows processed", total)
    unique, conflicts = db.execute("SELECT count(*),coalesce(sum(y=-1),0) FROM docs").fetchone()
    db.execute("DELETE FROM docs WHERE y=-1")
    db.execute("CREATE INDEX split_order ON docs(part,k)")
    db.commit()
    counts = {p:[0,0] for p in ("train","validation","test")}
    for part,y,n in db.execute("SELECT part,y,count(*) FROM docs GROUP BY part,y"):
        counts[part][y] = n
    if any(min(v)==0 for v in counts.values()):
        raise ValueError("A split is missing a class")
    return dict(rows=total,blank=blank,truncated_rows=truncated,repeated_rows=total-blank-unique,
                conflicting_unique_inputs_removed=conflicts,retained=unique-conflicts,
                split_counts_safe_then_positive=counts)

def experiment(db):
    from scipy.sparse import hstack
    from sklearn.preprocessing import normalize
    from sklearn.metrics import brier_score_loss
    from sklearn.linear_model import LogisticRegression
    word=HashingVectorizer(n_features=2**17,alternate_sign=False,lowercase=False,ngram_range=(1,2))
    char=HashingVectorizer(n_features=2**18,alternate_sign=False,lowercase=False,analyzer="char_wb",ngram_range=(3,5))
    models={k:SGDClassifier(loss="hinge",alpha=1e-5,random_state=42,average=True)
            for k in ("word","character","combined")}
    def batches(split):
        cursor=db.execute("SELECT body,y FROM docs WHERE part=? ORDER BY k",(split,))
        while rows:=cursor.fetchmany(256):
            texts,y=zip(*rows)
            a=word.transform(texts)
            b=char.transform(texts)
            yield texts,np.array(y),dict(word=a,character=b,combined=normalize(hstack((a,b),format="csr")))
    count=0
    for texts,y,views in batches("train"):
        for k,model in models.items():
            model.partial_fit(views[k],y,classes=[0,1])
        count+=len(y)
        if count%10240==0: print("Training rows",count,flush=True)
    scores={k:[] for k in models}
    labels=[]; calibration=[]
    for texts,y,views in batches("validation"):
        # Independent hash from the original split. Keep matching templates together.
        calibration.extend(digest("calibration:"+MASK.sub(" ",t))[0]<128 for t in texts)
        labels.extend(y)
        for k,model in models.items():
            scores[k].extend(model.decision_function(views[k]))
    labels=np.array(labels); cal=np.array(calibration)
    if any(len(set(labels[m]))!=2 for m in (cal,~cal)):
        raise ValueError("Insufficient validation groups")
    results={}
    for k,values in scores.items():
        margins=np.array(values)
        fit=LogisticRegression().fit(margins[cal,None],labels[cal])
        probs=fit.predict_proba(margins[~cal,None])[:,1]
        def summary(y,p):
            tn,fp,fn,tp=confusion_matrix(y,p,labels=[0,1]).ravel().tolist()
            return dict(n=len(y),false_alarms=fp,misses=fn,fpr=fp/(tn+fp),recall=tp/(fn+tp),
                        macro_f1=classification_report(y,p,output_dict=True,zero_division=0)["macro avg"]["f1-score"])
        results[k]=dict(full_validation=summary(labels,margins>0),
                        comparison_raw=summary(labels[~cal],margins[~cal]>0),
                        comparison_calibrated=summary(labels[~cal],probs>=.5),
                        brier=float(brier_score_loss(labels[~cal],probs)))
    return results

def main():
    os.umask(0o077)
    src=ROOT/"raw"/"Balanced_Dataset.csv"
    with src.open("rb") as f:
        if hashlib.file_digest(f,lambda:hashlib.md5(usedforsecurity=False)).hexdigest()!=EXPECTED:
            raise SystemExit("Training CSV differs from Zenodo 17314806")
    out=ROOT/"evaluation"
    out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as temp, closing(sqlite3.connect(Path(temp)/"train.db")) as db:
        with src.open(encoding="utf-8-sig",newline="") as f:
            data=prepare(db,f)
        if data["retained"]!=192435: raise SystemExit("Unexpected split")
        result=experiment(db)
    report=dict(source="Zenodo 17314806",data=data,sklearn=sklearn.__version__,metrics=result,
                limitations="Development validation only. Positive includes spam/scam. Brier score and comparison metrics use only the non-calibration half. No deployed model changes.")
    with tempfile.NamedTemporaryFile(mode="w",dir=out,prefix="candidates-",suffix=".json",delete=False) as f:
        json.dump(report,f,indent=2,allow_nan=False)
        print(json.dumps(result,indent=2))
        print("Report",f.name)
if __name__=="__main__":
    main()
