"""Train a separate challenger on analyst-labelled excerpts for offline evaluation."""
import sqlite3,json,tempfile,csv,os
from contextlib import closing
from pathlib import Path
from .config import DATA_DIR
from .ml import evaluate

# The bundled fixtures must stay out of model development, even if renamed.
FIXTURES={
    "9661e784fdd13cc37071457f09241111d9cf016d55598377ba9dc63dc43e5bcf",
    "c9e6fe736d671ab3dc3a271fef3f44ab7e121d8a1fca204fa60d7f2e7d8c7d17",
}

def extract(root,stats=None):
    from collections import Counter
    examples={}
    excluded=set(FIXTURES)
    blocked=set()
    with closing(sqlite3.connect((Path(root).absolute()/"investigations.sqlite3").as_uri()+"?mode=ro",uri=True)) as db:
        db.execute("BEGIN")
        for digest,detail in db.execute("""SELECT c.sha256,a.detail FROM cases c JOIN audit a
                ON c.id=a.case_id WHERE a.event='decision'"""):
            if any(t.strip().casefold()=="simulation" for t in json.loads(detail).get("tags",[])):
                excluded.add(digest)
        for report,detail,digest in db.execute("""SELECT c.report,a.detail,c.sha256 FROM cases c JOIN audit a ON a.case_id=c.id
          WHERE a.id IN (SELECT max(id) FROM audit WHERE event='decision' GROUP BY case_id)"""):
            label=json.loads(detail)["label"]
            if digest not in excluded and label not in ("legitimate","phishing"):continue
            msg=json.loads(report)["message"]
            text=" ".join((msg["subject"]+" "+msg["body_excerpt"]).casefold().split())[:12000]
            if not text:continue
            if digest in excluded:
                blocked.add(text)
                continue
            examples.setdefault(text,set()).add(label)
    eligible=[(text,next(iter(labels))) for text,labels in examples.items() if len(labels)==1 and text not in blocked]
    if stats is not None:
        counts=Counter(label for _,label in eligible)
        stats.update(legitimate=counts["legitimate"],phishing=counts["phishing"],
                     excluded_examples=len(blocked),conflicting_examples=sum(len(v)>1 and k not in blocked for k,v in examples.items()))
    return eligible

def train(root=DATA_DIR):
    examples=extract(root)
    if min(sum(y==c for _,y in examples) for c in ("legitimate","phishing"))<10:
        raise ValueError("Need 10 distinct, nonconflicting examples per class.")
    if len(examples)>10000:raise ValueError("Local experiment limit is 10,000 examples")
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/"labels.csv"
        with path.open("w",newline="",encoding="utf8") as f:
            w=csv.writer(f)
            w.writerow(["text","label"])
            w.writerows(examples)
        folder=Path(tempfile.mkdtemp(dir=root,prefix="experiment-"))
        metrics=evaluate(path,folder/"candidate.json")
        (folder/"metrics.json").write_text(json.dumps(metrics,indent=2))
        print("Private experiment",folder)
        return metrics

if __name__=="__main__":
    print(json.dumps(train(),indent=2))
