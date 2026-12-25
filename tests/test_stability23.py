import json
import tempfile
import unittest
from pathlib import Path
from fastapi.testclient import TestClient
from mailevidence.api import create_app
from mailevidence.integrity import audit, matches
from mailevidence.service import ingest
from mailevidence.review import queue

class Stability(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.app = create_app(self.root)
        self.store = self.app.state.store
        self.raw = b"From: operations@example.org\nSubject: Meeting\n\nAgenda"
        self.case = ingest(self.store,self.raw,"example.eml")[0]
        self.key = self.case["id"]
        self.path = self.store.evidence/self.case["evidence"]["sha256"]

    def edit(self,sql):
        with self.store.connect() as db:
            db.execute("UPDATE cases SET "+sql+" WHERE id=?",(self.key,))

    def test_audit_preserves_records(self):
        before = self.store.get(self.key)
        self.assertEqual(audit(self.root),dict(cases=1,evidence_failures=0,report_errors=0,orphan_indicators=0))
        self.assertEqual(self.store.get(self.key),before)
        self.assertEqual(self.path.read_bytes(),self.raw)

    def test_missing_database(self):
        with self.assertRaises(ValueError):
            audit(self.root/"absent")
        self.assertFalse((self.root/"absent").exists())

    def test_index_mismatch(self):
        self.edit("original_sha256='invalid'")
        self.assertEqual(self.store.verify(self.key),dict(sha256=True,original_sha256=False))
        self.assertEqual(audit(self.root)["evidence_failures"],1)

    def test_missing_evidence(self):
        self.path.unlink()
        self.assertFalse(any(self.store.verify(self.key).values()))
        self.assertFalse(self.path.exists())

    def test_symlink(self):
        other=self.root/"other"
        self.path.rename(other)
        self.path.symlink_to(other)
        self.assertFalse(any(self.store.verify(self.key).values()))
        with self.assertRaises(ValueError):
            self.store.preserve(self.raw)

    def test_malformed_digest(self):
        for bad in ("../outside",None,"X"*64,42):
            self.assertFalse(matches(self.store.evidence,bad))

    def test_distinct_original(self):
        rep=self.store.save(self.case,self.raw,original=b"original")
        (self.store.evidence/rep["evidence"]["original_sha256"]).write_bytes(b"changed")
        self.assertEqual(self.store.verify(rep["id"]),dict(sha256=True,original_sha256=False))

    def test_bad_report_isolated(self):
        self.edit("report='{'")
        valid=ingest(self.store,self.raw,"second.eml")[0]
        q=queue(self.store)
        self.assertEqual(q["unreadable"],1)
        self.assertEqual([r["id"] for r in q["rows"]],[valid["id"]])
        self.assertEqual(audit(self.root)["report_errors"],1)
        self.assertFalse(any(self.store.verify(self.key).values()))

    def test_score_mismatch(self):
        self.edit("score=999")
        self.assertEqual(audit(self.root)["report_errors"],1)

    def test_case_workflow(self):
        with TestClient(self.app) as c:
            base="/api/cases/"+self.key
            self.assertEqual(c.patch(base,json={"status":"resolved","notes":"reviewed"}).status_code,200)
            self.assertEqual(c.get("/api/review").json()["rows"],[])
            self.assertTrue(all(c.get(base+"/verify").json().values()))
            for fmt in ("html","json","pdf","jsonl","csv"):
                response=c.get(base+"/export/"+fmt)
                self.assertEqual(response.status_code,200)
                self.assertTrue(response.content)
            self.assertEqual(c.get(base).json()["notes"],"reviewed")
