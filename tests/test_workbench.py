import csv
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from email.message import EmailMessage
from unittest.mock import patch

from mailevidence.engine import analyze_email, AnalysisError, load_messages
from mailevidence.attachments import inspect, magic_kind
from mailevidence.utils import score_findings, finding, hashes, canonical_url, public_ip
from mailevidence.service import ingest
from mailevidence.storage import Store
from mailevidence.intelligence import import_csv,passive_lookup
from mailevidence.reports import html_report,pdf_report,ioc_csv,siem_event
from mailevidence.api import create_app
from fastapi.testclient import TestClient

ROOT=Path(__file__).resolve().parents[1]
BENIGN=(ROOT/"samples/benign.eml").read_bytes()
SUSPICIOUS=(ROOT/"samples/suspicious.eml").read_bytes()

class EngineTests(unittest.TestCase):
    def test_benign(self):
        r=analyze_email(BENIGN)
        self.assertEqual(r["risk"]["level"],"low")
        self.assertEqual(r["hashes"],hashes(BENIGN))
        self.assertEqual(r["coverage"]["auth_results"],"not present; not a pass")

    def test_suspicious(self):
        r=analyze_email(SUSPICIOUS)
        self.assertIn(r["risk"]["level"],["high","critical"])
        codes={f["code"] for f in r["findings"]}
        self.assertTrue({"link_mismatch","reply_domain","auth_dmarc","credential_request"}<=codes)
        self.assertEqual(r["links"][0]["domain"],"destination.invalid")
        self.assertFalse(r["authentication"][0]["trusted_by_configuration"])

    def test_claimed_auth_alignment(self):
        raw=b"From: a@example.org\nAuthentication-Results: mx.example.org; spf=pass smtp.mailfrom=a@example.org; dkim=pass header.d=other.example\n\nHello"
        r=analyze_email(raw,trusted_authserv=["mx.example.org"])
        self.assertTrue(r["authentication"][0]["trusted_by_configuration"])
        self.assertTrue(r["authentication_alignment"][0]["exact_alignment"])
        self.assertFalse(r["authentication_alignment"][1]["exact_alignment"])

    def test_hashes_and_attachment(self):
        m=EmailMessage();m["From"]="a@example.org";m["Subject"]="File";m.set_content("attached")
        b=b"MZ"+b"\x00"*20
        m.add_attachment(b,maintype="application",subtype="octet-stream",filename="invoice.pdf")
        r=analyze_email(m.as_bytes())
        self.assertEqual(r["attachments"][0]["hashes"],hashes(b))
        self.assertIn("file_type_mismatch",{f["code"] for f in r["findings"]})

    def test_duplicate_attachments(self):
        m=EmailMessage();m["From"]="a@example.org";m.set_content("attached")
        for f in ("a.txt","b.txt"):m.add_attachment(b"same",maintype="application",subtype="octet-stream",filename=f)
        r=analyze_email(m.as_bytes())
        self.assertIn("duplicate_attachment",{f["code"] for f in r["findings"]})

    def test_mime_encoded(self):
        m=EmailMessage();m["From"]="a@example.org";m["Subject"]="Привет";m.set_content("https://example.org/test",cte="base64")
        r=analyze_email(m.as_bytes())
        self.assertEqual(r["message"]["subject"],"Привет")
        self.assertEqual(r["links"][0]["domain"],"example.org")

    def test_nested_mime(self):
        m=EmailMessage();m["From"]="a@example.org";m.set_content("https://example.org/")
        m.add_alternative("<a href='https://example.org/'>Example</a>",subtype="html")
        r=analyze_email(m.as_bytes());self.assertEqual(len(r["links"]),1)

    def test_message_no_headers(self):
        with self.assertRaises(AnalysisError):analyze_email(b"not an email")

    def test_no_non_http_urls(self):
        self.assertIsNone(canonical_url("javascript:alert(1)"))
        self.assertIsNone(canonical_url("file:///etc/passwd"))
        self.assertFalse(public_ip("127.0.0.1"))

    def test_score_dedup_and_cap(self):
        f=finding("same","url","high",35,"A","x","r")
        self.assertEqual(score_findings([f]*20),(35,"medium"))
        self.assertEqual(score_findings([f,{**f,"code":"two"},{**f,"code":"three"}]),(100,"critical"))

    def test_pdf_marker(self):
        a,fs=inspect("test.pdf","application/pdf",b"%PDF-1.4\n/JavaScript\n")
        self.assertEqual(a["kind"],"pdf")
        self.assertIn("pdf_active_content",{f["code"] for f in fs})

    def test_archive_metadata_only(self):
        b=io.BytesIO()
        with zipfile.ZipFile(b,"w") as z:z.writestr("../bad.js","test only");z.writestr("word/vbaProject.bin",b"test marker")
        a,fs=inspect("sample.docx","application/zip",b.getvalue())
        self.assertEqual(a["archive"]["inspected"],"metadata only")
        self.assertTrue({"office_container","archive_path","archive_executable"}<={f["code"] for f in fs})

    def test_inert_html(self):
        raw=b"From: test@example.org\nContent-Type: text/html\nSubject: <script>alert(1)</script>\n\n<script>alert(9)</script><p>Normal text</p>"
        r=analyze_email(raw)
        self.assertNotIn("alert(9)",r["message"]["body_excerpt"])
        exported=html_report(r).decode()
        self.assertNotIn("<script>",exported)
        self.assertIn("&lt;script&gt;",exported)

    def test_deep_optional_scanners_missing(self):
        with patch("mailevidence.attachments.run_tool",return_value={"status":"unavailable","output":""}):
            info,fs=inspect("sample.bin","application/octet-stream",b"static fixture",deep=True)
        self.assertEqual(info["tools"]["clamav"]["status"],"unavailable")
        self.assertNotIn("clamav_match",{f["code"] for f in fs})

    def test_mbox(self):
        data=b"From sender Sat Dec  1 10:00:00 2026\n"+BENIGN+b"\nFrom sender Sat Dec  1 10:01:00 2026\n"+SUSPICIOUS+b"\n"
        self.assertEqual(len(list(load_messages(data,"test.mbox"))),2)

class StoreTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory()
        self.store=Store(self.t.name)
    def tearDown(self):self.t.cleanup()

    def test_case_and_evidence(self):
        r=ingest(self.store,BENIGN,"legitimate.eml")[0]
        self.assertTrue(self.store.verify(r["id"])["sha256"])
        self.assertTrue(self.store.update(r["id"],"resolved","Reviewed"))
        self.assertEqual(self.store.get(r["id"])["notes"],"Reviewed")
        self.assertEqual(self.store.overview()["total"],1)

    def test_integrity_tampering(self):
        r=ingest(self.store,BENIGN,"legitimate.eml")[0]
        (self.store.evidence/r["hashes"]["sha256"]).write_bytes(b"changed")
        self.assertFalse(self.store.verify(r["id"])["sha256"])

    def test_correlation(self):
        a=ingest(self.store,SUSPICIOUS,"a.eml")[0]
        b=ingest(self.store,SUSPICIOUS,"b.eml")[0]
        self.assertEqual(self.store.related(a["id"])[0]["id"],b["id"])
        self.assertGreaterEqual(self.store.related(a["id"])[0]["shared_indicators"],2)

    def test_local_feed_and_refresh(self):
        r=ingest(self.store,SUSPICIOUS,"a.eml")[0]
        self.assertEqual(import_csv(self.store,ROOT/"samples/intelligence.csv")["imported"],1)
        result=self.store.refresh_intel(r["id"])
        self.assertEqual(result["intelligence"][0]["source"],"synthetic-demo")
        self.assertIn("intelligence_hit",{f["code"] for f in result["findings"]})

    def test_provider_consent(self):
        with self.assertRaises(ValueError):passive_lookup(self.store,"virustotal","sha256","a"*64,False)
        with self.assertRaises(ValueError):passive_lookup(self.store,"abuseipdb","ip","127.0.0.1",True)

    def test_provider_mock_cache(self):
        calls=[]
        def fake(*args):
            calls.append(args)
            return {"status":"ok","verdict":"suspicious","detail":"mock"}
        with patch.dict(os.environ,{"VT_API_KEY":"dummy"}):
            p=passive_lookup(self.store,"virustotal","sha256","a"*64,True,fake)
            q=passive_lookup(self.store,"virustotal","sha256","a"*64,True,fake)
        self.assertEqual(p["status"],"ok")
        self.assertTrue(q["cached"])
        self.assertEqual(len(calls),1)

    def test_urlhaus_query_privacy(self):
        with self.assertRaises(ValueError):
            passive_lookup(self.store,"urlhaus","url","https://example.org/?token=private",True)
        with self.assertRaises(ValueError):
            passive_lookup(self.store,"urlhaus","url","https://user:pass@example.org/",True)

    def test_urlscan_mock(self):
        with patch.dict(os.environ,{"URLSCAN_API_KEY":"dummy"}):
            result=passive_lookup(self.store,"urlscan","domain","example.org",True,
              lambda *args: {"status":"ok","verdict":"unknown","detail":"mock historical results"})
        self.assertEqual(result["verdict"],"unknown")

    def test_exports(self):
        r=ingest(self.store,SUSPICIOUS,"a.eml")[0]
        self.assertTrue(pdf_report(r).startswith(b"%PDF"))
        self.assertIn("indicator_defanged",ioc_csv(r).decode("utf-8-sig"))
        self.assertEqual(siem_event(r)["provider"],"MailEvidence")
        self.assertIn("hxxps",html_report(r).decode())

class APITests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory()
        self.client=TestClient(create_app(Path(self.t.name)))
    def tearDown(self):
        self.client.close();self.t.cleanup()
    def upload(self):
        response=self.client.post("/api/analyze",files={"files":("demo.eml",SUSPICIOUS,"message/rfc822")},data={"deep":"false"})
        self.assertEqual(response.status_code,200,response.text)
        self.assertEqual(response.json()["errors"],[])
        return response.json()["cases"][0]["id"]
    def test_dashboard_and_assets(self):
        self.assertEqual(self.client.get("/").status_code,200)
        self.assertIn("script-src 'self'",self.client.get("/").headers["Content-Security-Policy"])
        self.assertEqual(self.client.get("/static/app.js").status_code,200)
    def test_upload_case_and_export(self):
        case_id=self.upload()
        self.assertEqual(self.client.get("/api/overview").json()["total"],1)
        self.assertEqual(self.client.get("/api/cases/"+case_id).status_code,200)
        self.assertEqual(self.client.patch("/api/cases/"+case_id,json={"status":"resolved","notes":"test"}).status_code,200)
        self.assertTrue(self.client.get("/api/cases/"+case_id+"/verify").json()["sha256"])
        for fmt in ("json","html","csv","pdf","jsonl"):
            r=self.client.get("/api/cases/"+case_id+"/export/"+fmt)
            self.assertEqual(r.status_code,200,fmt)
            self.assertIn("attachment",r.headers["content-disposition"])
    def test_cross_origin_rejected(self):
        self.assertEqual(self.client.get("/api/cases",headers={"Origin":"https://external.invalid"}).status_code,403)
        self.assertEqual(self.client.get("/api/cases",headers={"Host":"external.invalid"}).status_code,403)
    def test_invalid_extension(self):
        r=self.client.post("/api/analyze",files={"files":("test.exe",BENIGN,"application/octet-stream")})
        self.assertEqual(r.status_code,200)
        self.assertTrue(r.json()["errors"])
    def test_multiple_upload(self):
        r=self.client.post("/api/analyze",files=[("files",("one.eml",BENIGN,"message/rfc822")),("files",("two.eml",SUSPICIOUS,"message/rfc822"))])
        self.assertEqual(len(r.json()["cases"]),2)
    def test_invalid_case(self):
        self.assertEqual(self.client.get("/api/cases/no-such-case").status_code,404)
    def test_lookup_without_consent(self):
        r=self.client.post("/api/lookup",json={"provider":"virustotal","type":"sha256","value":"a"*64})
        self.assertEqual(r.status_code,400)

if __name__=="__main__":unittest.main()
