import json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from email.message import EmailMessage
from mailevidence.storage import Store
from mailevidence.service import ingest
from mailevidence.engine import analyze_email
from mailevidence.sections import sample,secondary_health,summary
from mailevidence.review import queue
from mailevidence.reports import html_report,pdf_report
from mailevidence.ai import summarize

def fake(path,text):
    flag="endtoken" in text
    return {"model":"Linear SVM · fixture","prediction":"Phishing / spam / scam pattern" if flag else "Legitimate pattern","margin":2 if flag else -2}

class SectionTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.store=Store(Path(d.name))
        (self.store.root/"advisory-svm.bin").write_bytes(b"fixture")
        for p in (patch.dict(os.environ,{"MAILEVIDENCE_SECONDARY":"off"}),patch("mailevidence.service._local_svm",fake)):
            p.start()
            self.addCleanup(p.stop)
    def case(self,text,html=False):
        m=EmailMessage()
        m["From"]="Amazon Support <sender@example.org>"
        m["Subject"]="Meeting"
        m["Message-ID"]="<sample@example.org>"
        m.set_content(text,subtype="html" if html else "plain")
        raw=m.as_bytes()
        r=ingest(self.store,raw,"test.eml")[0]
        self.assertEqual(r["risk"],analyze_email(raw)["risk"])
        self.assertTrue(all(self.store.verify(r["id"]).values()))
        return r
    def test_long(self):
        r=self.case("agenda "*1200+"endtoken")
        self.assertTrue(r["review"]["section_conflict"])
        self.assertEqual(len(r["sections"]["rows"]),5)
        self.assertNotIn("endtoken",json.dumps(r["sections"]))
        self.assertTrue(queue(self.store)["rows"][0]["section_conflict"])
    def test_html(self):
        r=self.case("<b>"+"agenda "*1300+"endtoken</b>",True)
        self.assertTrue(r["sections"]["section_disagreement"])
    def test_hidden_script(self):
        r=self.case("<p>meeting</p><script>endtoken</script>",True)
        self.assertFalse(any(x["primary"] for x in r["sections"]["rows"]))
    def test_quote(self):
        r=self.case("agenda "*1300+"\nOn Tuesday Bob wrote:\nendtoken")
        self.assertTrue(any(x["quoted"] for x in r["sections"]["rows"]))
        self.assertFalse(r["sections"]["section_disagreement"])
    def test_clipping(self):
        r=self.case("test "*53000)
        self.assertTrue(r["coverage"]["section_input_limited"])
    def test_recruitment(self):
        self.assertIn("job_fee",self.case("Job interview processing fee")["sections"]["advice"])
    def test_identity(self):
        self.assertIn("brand",self.case("meeting")["sections"]["advice"])
    def test_no_claim_on_warning(self):
        self.assertNotIn("code_request",self.case("Never share your security code")["sections"]["advice"])
    def test_redirect(self):
        self.assertIn("redirect",self.case("https://example.org/?next=https%3A%2F%2Fother.example")["sections"]["advice"])
    def test_payment(self):
        self.assertIn("bank_change",self.case("Use the new bank details")["sections"]["advice"])
    def test_negative(self):
        r=analyze_email(b"From: x@example.org\n\nYour receipt was processed.")
        from mailevidence.sections import advice
        self.assertEqual(set(advice(r,[("Plain","Your receipt was processed.")])),{"notification"})
    def test_corrupt_candidate(self):
        os.environ["MAILEVIDENCE_SECONDARY"]=str(self.store.root/"advisory-svm.bin")
        self.assertEqual(secondary_health(),"Unavailable or invalid")
        self.assertEqual(self.case("meeting")["sections"]["secondary"],"Unavailable or invalid")
    def test_comparison(self):
        os.environ["MAILEVIDENCE_SECONDARY"]=str(self.store.root/"advisory-svm.bin")
        with patch("mailevidence.sections.secondary",side_effect=lambda xs,p:[1]*len(xs)):
            r=self.case("meeting")
        self.assertTrue(r["review"]["model_conflict"])
    def test_legacy(self):
        self.assertEqual(summary({}),[])
    def test_fallback(self):
        r=self.case("agenda "*1300+"endtoken")
        with patch("httpx.Client",side_effect=RuntimeError):
            self.assertIn("ending",summarize(r)["summary"])
        self.assertIn(b"ending",html_report(r))
        self.assertTrue(pdf_report(r).startswith(b"%PDF"))
