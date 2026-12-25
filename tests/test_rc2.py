import tempfile,unittest
from pathlib import Path
from fastapi.testclient import TestClient
from mailevidence.api import create_app
from mailevidence.service import ingest
from mailevidence.reports import ioc_csv,pdf_report
from mailevidence.integrity import audit
from mailevidence.lab import extract
from unittest.mock import patch
from importlib.util import find_spec
import io

class ReleaseChecks(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        app=create_app(self.root)
        self.c=TestClient(app)
        self.addCleanup(self.c.close)
        self.s=app.state.store
        self.data=b"From: test@example.org\nSubject: Report\n\nMonthly dashboard"
        self.k=self.add(self.data)
        self.base="/api/cases/"+self.k

    def add(self,raw):
        return ingest(self.s,raw,"test.eml")[0]["id"]

    def mark(self,key,label,tags=""):
        self.assertEqual(self.c.put("/api/cases/"+key+"/decision",json={"label":label,"tags":tags}).status_code,200)

    def counts(self):
        return self.c.get("/api/desk").json()["labels"]

    def test_count(self):
        for _ in range(9):self.add(self.data)
        self.mark(self.k,"phishing","simulation")
        self.assertEqual(self.counts(),{"phishing":1,"unreviewed":9})
        self.mark(self.k,"unreviewed")
        self.assertEqual(self.counts(),{"unreviewed":10})

    def test_samples(self):
        for name in ["benign.eml","suspicious.eml"]:
            key=self.add((Path(__file__).resolve().parents[1]/"samples"/name).read_bytes())
            self.mark(key,"legitimate")
        self.assertEqual(extract(self.root),[])

    def test_simulation_history(self):
        self.mark(self.k,"phishing","Team, SimuLation")
        self.mark(self.k,"legitimate")
        self.mark(self.add(self.data),"legitimate")
        self.mark(self.add(self.data.replace(b"test@",b"alias@")),"legitimate")
        self.assertEqual(extract(self.root),[])

    def test_private_counts(self):
        self.mark(self.k,"legitimate")
        result=self.c.get("/api/training-summary")
        self.assertEqual(result.json()["legitimate"],1)
        self.assertNotIn("dashboard",result.text)
        self.assertFalse(list(self.root.glob("experiment-*")))

    def test_reanalysis(self):
        self.mark(self.k,"legitimate")
        self.s.update(self.k,"resolved","old")
        a=self.s.get(self.k)
        response=self.c.post(self.base+"/reanalyze",json={})
        self.assertEqual(response.status_code,200)
        new=self.s.get(response.json()["id"])
        self.assertEqual(new["reanalysis_of"],self.k)
        self.assertEqual(new["evidence"]["sha256"],a["evidence"]["sha256"])
        self.assertEqual(new["decision"]["label"],"unreviewed")
        self.assertEqual(new["notes"],"")
        self.assertEqual(new["status"],"open")
        before=self.s.get(self.k)
        for field in ["risk","decision","timeline","notes","status","evidence"]:
            self.assertEqual(before[field],a[field])
        self.assertEqual(audit(self.root)["evidence_failures"],0)

    def test_corrupt(self):
        next((self.root/"evidence").iterdir()).write_bytes(b"changed")
        self.assertEqual(self.c.post(self.base+"/reanalyze").status_code,409)
        self.assertEqual(self.s.overview()["total"],1)

    def test_container(self):
        old=self.s.get(self.k)
        new=self.s.save(old,self.data,original=b"box")
        self.assertEqual(self.c.post("/api/cases/"+new["id"]+"/reanalyze").status_code,409)

    def test_origin(self):
        self.assertEqual(self.c.post(self.base+"/reanalyze",headers={"Origin":"https://example.com"}).status_code,403)

    def test_payload(self):
        self.assertEqual(self.c.put(self.base+"/decision",content=b"x"*140000).status_code,413)

    def test_csv(self):
        self.assertIn("'  =",ioc_csv({"iocs":[dict(type="domain",display="  =example",sources=[])]}).decode())

    @unittest.skipUnless(find_spec("pypdf"),"Requires optional PDF reader")
    def test_pdf(self):
        from pypdf import PdfReader
        r=self.s.get(self.k)
        r["classifier"]=dict(model="Testing",margin=0.234,note="Review manually")
        r["coverage"]["scan_gaps"]=["long "*1400]
        text=" ".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf_report(r))).pages)
        self.assertIn("Classifier assessment",text)
        self.assertIn("0.234",text)
        self.assertNotIn("{'model'",text)
        self.assertIn("Continued",text)
