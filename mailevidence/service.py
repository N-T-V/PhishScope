from .engine import analyze_email,load_messages,AnalysisError
from .config import MAX_EMAIL,MAX_MBOX_MESSAGES

SVM_HASH = "a0397fa9a266c8a55df0601b2b08a739ba0053e144016ed33b0ea120af3706dc"

def ingest(store,data,filename,deep=False,trusted_authserv=(),verify_dkim=False):
    if not data or len(data)>MAX_EMAIL:
        raise AnalysisError("Each input must contain 1 byte to 16 MiB.")
    items=list(load_messages(data,filename))
    # Bound total work and derived input.
    if len(items)>MAX_MBOX_MESSAGES or sum(len(raw) for raw,_ in items)>MAX_EMAIL*2:
        raise AnalysisError("Converted payload exceeds permitted size.")
    reports=[]
    for raw,name in items:
        parts=[]
        r=analyze_email(raw,name,deep=deep,trusted_authserv=trusted_authserv,verify_dkim=verify_dkim,section_parts=parts)
        model=store.root/"classifier.json"
        if model.is_file():
            from .ml import predict
            try:
                r["classifier"]=predict(model,r["message"]["subject"]+" "+r["message"]["body_excerpt"])
            except Exception:
                r["classifier"]={"note":"Classifier unavailable or invalid; rule analysis retained."}
        elif (store.root/"advisory-svm.bin").is_file():
            try:
                r["classifier"] = _local_svm(store.root/"advisory-svm.bin", r["message"]["body_excerpt"])
            except Exception:
                r["classifier"] = {"note":"SVM unavailable. Rule analysis retained."}
        from .sections import analyze_sections
        primary=None
        if "margin" in r.get("classifier",{}):
            primary=lambda t:_local_svm(store.root/"advisory-svm.bin",t)
        try:
            r["sections"]=analyze_sections(r,parts,primary)
        except Exception:
            r["sections"]=dict(primary_gap=True,secondary="Not compared",rows=[],advice={},
                               model_disagreement=False,section_disagreement=False)
        reports.append(store.save(r,raw,original=data,original_name=filename))
    return reports

def _local_svm(path, excerpt):
    import hashlib, unicodedata
    import numpy as np
    from sklearn.feature_extraction.text import HashingVectorizer
    with path.open("rb") as f:
        data = f.read(131073*8+1)
    if len(data)!=131073*8 or hashlib.sha256(data).hexdigest()!=SVM_HASH:
        raise ValueError("Invalid weights")
    weights = np.frombuffer(data,dtype="<f8")
    text = " ".join(unicodedata.normalize("NFKC",excerpt).casefold().split())[:6000]
    row = HashingVectorizer(n_features=2**17,alternate_sign=False,ngram_range=(1,2),
                            lowercase=False,norm="l2",dtype=np.float64).transform([text])
    if not row.nnz:
        return {"note":"Insufficient text for a local SVM prediction."}
    margin = float((row @ weights[1:])[0]+weights[0])
    if not np.isfinite(margin):
        raise ValueError("Nonfinite margin")
    return {"model":"Linear SVM · "+hashlib.sha256(data).hexdigest()[:12],
            "prediction":"Phishing / spam / scam pattern" if margin>0 else "Legitimate pattern",
            "margin":round(margin,5),
            "note":"Experimental excerpt analysis. Margin is not a probability. Excluded from risk score."}
