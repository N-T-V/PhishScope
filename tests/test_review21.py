import unittest, tempfile, json, copy
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
from mailevidence.review import assess,health
from mailevidence.api import create_app
from mailevidence.service import ingest
from mailevidence.ai import summarize
from mailevidence.storage import Store
from mailevidence.reports import html_report, pdf_report
from mailevidence.attachments import inspect

class ReviewTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.s=Store(self.root)
        self.r=ingest(self.s,b"From: x@example.org\nSubject: Account\n\nPrivate delivery status","demo.eml")[0]
    def test_overlap(self):
        self.assertIn("official app",self.r["review"]["checks"][0])
    def test_boundary(self):
        self.r["classifier"]=dict(model="Linear SVM",prediction="Legitimate pattern",margin=-.5)
        original=copy.deepcopy(self.r)
        a=assess(self.r)
        self.assertTrue(a["near_boundary"])
        self.assertEqual(a["route"],"Manual review")
        self.assertEqual(self.r,original)
    def test_conflict(self):
        self.r["classifier"]=dict(model="Linear SVM",prediction="Legitimate pattern",margin=-3)
        self.r["risk"]["score"]=75
        a=assess(self.r)
        self.assertTrue(a["conflict"])
        self.assertEqual(a["route"],"Priority review")
    def test_unavailable(self):
        self.r["classifier"]={"note":"error"}
        self.assertEqual(assess(self.r)["route"],"Manual review")
    def test_queue(self):
        with TestClient(create_app(self.root)) as c:
            v=c.get("/api/review").json()
            self.assertEqual(len(v["rows"]),1)
            self.assertNotIn("Private",json.dumps(v))
            self.s.update(self.r["id"],"resolved","")
            self.assertFalse(c.get("/api/review").json()["rows"])
    def test_bad_model(self):
        (self.root/"advisory-svm.bin").write_bytes(b"test")
        self.assertIn("mismatch",health(self.root))
    def test_reports(self):
        self.assertIn(b"Analyst triage",html_report(self.r))
        self.assertTrue(pdf_report(self.r).startswith(b"%PDF"))
    def test_ai(self):
        with patch("httpx.Client") as client:
            c=client.return_value.__enter__.return_value
            c.get.return_value.json.return_value={"models":[{"name":"qwen2.5:3b"}]}
            for code,done,ok in [("missing_message_id",True,True),("unknown_claim",True,False),("missing_message_id",False,False)]:
                c.post.return_value.json.return_value={"done":done,"response":json.dumps({"priority":[code]})}
                a=summarize(self.r)
                self.assertEqual(a["ai_used"],ok)
                self.assertNotIn("unknown_claim",a["summary"])
                self.assertNotIn("Private",c.post.call_args.kwargs["json"]["prompt"])
    def test_container_only(self):
        import io,zipfile
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,'w') as z:z.writestr("word/vbaProject.bin",b"marker")
        _,fs=inspect("test.docm","application/octet-stream",buf.getvalue(),False)
        self.assertEqual([f["points"] for f in fs if f["code"]=="office_container"],[0])
