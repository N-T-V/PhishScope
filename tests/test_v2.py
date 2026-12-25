import io,os,json,unittest,tempfile,importlib.util
from pathlib import Path
from unittest.mock import patch,MagicMock
from email.message import EmailMessage
from reportlab.pdfgen.canvas import Canvas
from fastapi.testclient import TestClient
from mailevidence.api import create_app
from mailevidence.storage import Store
from mailevidence.service import ingest
from mailevidence.engine import analyze_email
from mailevidence.intelligence import passive_lookup
from mailevidence.attachments import inspect
from mailevidence.ai import summarize
from mailevidence.utils import score_findings
from mailevidence.ml import evaluate,predict

RAW=b'From: analyst@example.org\nMessage-ID: <q@example.org>\n\nhttps://example.com/'
class ReleaseTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        self.store=Store(self.root)
        self.r=ingest(self.store,RAW,"demo.eml")[0]

    def test_contributions(self):
        fs=[dict(code=k,points=p) for k,p in [('a',30),('a',40),('b',80)]]
        self.assertEqual(score_findings(fs)[0],sum(f["contribution"] for f in fs))
        self.assertEqual(fs[0]["contribution"],0)

    def test_payment(self):
        self.assertIn("payment_change",[f["code"] for f in analyze_email(RAW+b"\nchange my bank details")["findings"]])

    def test_conflict(self):
        msg=b'Authentication-Results: one; spf=pass\nAuthentication-Results: two; spf=fail\n'+RAW
        self.assertIn("auth_conflict_spf",[f["code"] for f in analyze_email(msg)["findings"]])

    def test_history(self):
        with patch.dict(os.environ,{"URLHAUS_AUTH_KEY":"mock"}):
            for payload,expected in [({"status":"ok","verdict":"malicious","detail":"mock"},35),({"status":"not_found"},0)]:
                passive_lookup(self.store,"urlhaus","url","https://example.com/",True,lambda *a:payload)
                with self.store.connect() as c:c.execute("UPDATE provider_cache SET created=0")
                self.assertEqual(self.store.refresh_intel(self.r["id"])["risk"]["score"],expected)
        with self.store.connect() as c:self.assertEqual(c.execute("SELECT COUNT(*) FROM lookup_history").fetchone()[0],2)

    def test_expired(self):
        with self.store.connect() as c:
            c.execute("INSERT INTO intel VALUES('url','https://example.com/','urlhaus','malicious','fixture','2001-01-01T00:00:00+00:00')")
        case=self.store.refresh_intel(self.r["id"])
        self.assertEqual(case["risk"]["score"],0)
        self.assertEqual(case["coverage"]["expired_intelligence"],1)

    def test_privacy(self):
        with self.assertRaises(ValueError):passive_lookup(self.store,"malwarebazaar","url","https://example.org",True)

    def test_local_only(self):
        with self.assertRaises(ValueError):summarize(self.r,'model:cloud')

    def test_assistant(self):
        with patch("httpx.Client") as client:
            c=client.return_value.__enter__.return_value
            c.get.return_value.json.return_value={"models":[{"name":"qwen2.5:3b"}]}
            c.post.return_value.json.return_value={"response":"review"}
            r=summarize(self.r,question="verify evidence")
            self.assertTrue(r["references"])
            self.assertNotIn("example.org",c.post.call_args.kwargs["json"]["prompt"])

    def test_groups(self):
        ingest(self.store,RAW,"second.eml")
        with TestClient(create_app(self.root)) as c:
            r=c.get("/api/workspace").json()
            self.assertTrue(r["groups"])
            self.assertEqual(len(r["usage"]),5)
            self.assertTrue(all(c.get("/api/cases/"+self.r["id"]+"/verify").json().values()))

    @unittest.skipUnless(importlib.util.find_spec("pypdf"),"optional PDF worker")
    def test_title_only(self):
        buf=io.BytesIO()
        pdf=Canvas(buf);pdf.setTitle("Documentation: /JavaScript")
        pdf.drawString(50,600,"MailEvidence");pdf.save()
        with patch("mailevidence.attachments.run_tool",return_value={"status":"completed","exit_code":0,"output":"MailEvidence_PDF_Active_Markers test"}):
            a,fs=inspect("sample.pdf","application/pdf",buf.getvalue(),True)
        self.assertTrue(a["metadata"]["action_walk_complete"])
        self.assertEqual(a["metadata"]["actions"],[])
        self.assertEqual(score_findings(fs)[0],0)

    @unittest.skipUnless(importlib.util.find_spec("pypdf"),"optional PDF worker")
    def test_inert_action_dictionary(self):
        from pypdf.generic import DictionaryObject, NameObject
        from mailevidence.pdfcheck import inspect_actions
        obj=DictionaryObject({NameObject("/S"):NameObject("/JavaScript")})
        reader=MagicMock();reader.trailer={"/Root":obj}
        self.assertEqual(inspect_actions(reader),(["/JavaScript"],True))

    @unittest.skipUnless(importlib.util.find_spec("sklearn"),"optional sklearn")
    def test_model(self):
        data=self.root/"dataset.csv";model=self.root/"classifier.json"
        data.write_text("text,label\n"+"".join(f"team meeting {n},legitimate\nurgent request {n},phishing\n" for n in range(20)))
        evaluate(data,model)
        self.assertGreater(predict(model,"urgent request")["phishing_score"],predict(model,"team meeting")["phishing_score"])
        report=ingest(self.store,RAW,"test.eml")[0]
        self.assertIn("phishing_score",report["classifier"])
        self.assertEqual(report["risk"]["score"],0)

    def test_qr_source(self):
        m=EmailMessage();m["From"]="x@example.org";m.set_content("fixture")
        m.add_attachment(b"test",maintype="image",subtype="png",filename="image.png")
        a,_=inspect("image.png","image/png",b"test")
        a["qr_codes"]=["https://example.com/"]
        with patch("mailevidence.engine.inspect",return_value=(a,[])):
            r=analyze_email(m.as_bytes())
        self.assertEqual(r["links"][0]["source"],"QR · image.png")
