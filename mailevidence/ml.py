"""Experimental local text classifier evaluation. No model is silently loaded or trusted."""
import csv
import json
from pathlib import Path

def evaluate(dataset,save=None):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import classification_report, confusion_matrix
    examples={}
    with open(dataset,newline="",encoding="utf-8-sig") as f:
        rows=csv.DictReader(f)
        if not {"text","label"}.issubset(rows.fieldnames or []):
            raise ValueError("CSV requires text,label (legitimate or phishing).")
        for row in rows:
            label=(row["label"] or "").strip().lower()
            text=(row["text"] or "")[:12000].strip()
            if text and label in {"legitimate","phishing"}:
                if text in examples and examples[text]!=label: raise ValueError("Conflicting duplicate labels.")
                examples[text]=label
            if len(examples)>=10000: break
    texts=list(examples)
    labels=list(examples.values())
    if min(labels.count("legitimate"),labels.count("phishing"))<10:
        raise ValueError("Provide at least ten unique examples per class; more and campaign-separated evaluation are strongly recommended.")
    xtrain,xtest,ytrain,ytest=train_test_split(texts,labels,test_size=.3,random_state=42,stratify=labels)
    pipeline=make_pipeline(TfidfVectorizer(max_features=20000,ngram_range=(1,2)),LogisticRegression(max_iter=500,class_weight="balanced"))
    pipeline.fit(xtrain,ytrain)
    predicted=pipeline.predict(xtest)
    if save is not None:
        import os,tempfile
        vec,clf=pipeline.steps[0][1],pipeline.steps[1][1]
        weights={"format":"mail-logistic-1","vocab":{k:int(v) for k,v in vec.vocabulary_.items()},
                 "idf":vec.idf_.tolist(),"coeff":clf.coef_[0].tolist(),"bias":float(clf.intercept_[0])}
        with tempfile.NamedTemporaryFile("w",dir=save.parent,delete=False,encoding="utf-8") as f:
            json.dump(weights,f)
        os.replace(f.name,save)
    return {"samples":len(texts),"held_out":len(xtest),"report":classification_report(ytest,predicted,output_dict=True,zero_division=0),
            "confusion_matrix":confusion_matrix(ytest,predicted,labels=["legitimate","phishing"]).tolist(),
            "labels":["legitimate","phishing"],"warning":"Experimental random split; campaign/time separation and calibration are required before deployment. No model is enabled in the core."}

def predict(path,text):
    """Read numeric features only. Never deserialize executable model objects."""
    import math
    from sklearn.feature_extraction.text import CountVectorizer
    if path.stat().st_size>8_000_000:
        raise ValueError("Model exceeds limit")
    model=json.loads(path.read_text(encoding="utf-8"))
    if model["format"]!="mail-logistic-1":
        raise ValueError("Unknown model")
    row=CountVectorizer(vocabulary=model["vocab"],ngram_range=(1,2)).transform([text[:12000]])
    weights=[(i,float(n)*model["idf"][i]) for i,n in zip(row.indices,row.data)]
    norm=math.sqrt(sum(w*w for _,w in weights)) or 1
    value=model["bias"]+sum(model["coeff"][i]*w/norm for i,w in weights)
    if not math.isfinite(value):raise ValueError("Invalid weights")
    return {"phishing_score":round(1/(1+math.exp(-max(-40,min(40,value)))),4),
            "note":"Experimental local model, uncalibrated. Excluded from risk score."}
