from pathlib import Path
import tempfile, unittest, json, importlib.util
from fastapi.testclient import TestClient
from mailevidence.api import create_app
from mailevidence.service import ingest
from mailevidence.snapshot import copy_store
from mailevidence.lab import extract, train
from mailevidence.storage import Store

class Desk(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)/"live"
        app=create_app(self.root)
        self.store=app.state.store
        self.client=TestClient(app)
        self.addCleanup(self.client.close)
        self.raw=b"From: user@example.org\nSubject: report\n\nTeam meeting today"
        self.key=self.add(self.raw)
        self.base="/api/cases/"+self.key

    def add(self,data):
        return ingest(self.store,data,"mail.eml")[0]["id"]

    def decide(self,key,label,tags=""):
        return self.client.put("/api/cases/"+key+"/decision",json=dict(label=label,tags=tags))

    def test_decision(self):
        before=self.store.get(self.key)
        self.assertEqual(self.decide(self.key,"legitimate","Team, team, work").status_code,200)
        after=self.store.get(self.key)
        self.assertEqual(after["decision"]["tags"],["team","work"])
        self.assertEqual(before["risk"],after["risk"])
        self.assertEqual(after["timeline"][0]["event"],"decision")
        self.assertIn(b"team, work",self.client.get(self.base+"/export/html").content)
        self.assertEqual(self.client.get("/api/desk").json()["labels"],{"legitimate":1})

    def test_rejected(self):
        self.assertEqual(self.decide(self.key,"legitimate","<tag>").status_code,400)
        self.assertEqual(self.decide(self.key,"unknown").status_code,422)
        self.assertEqual(self.decide("missing","phishing").status_code,404)

    def test_duplicates(self):
        self.add(self.raw)
        rows=self.client.get("/api/review").json()["rows"]
        self.assertEqual(len(rows),2)
        self.assertEqual(rows[0]["copies"],2)
        self.assertEqual(rows[1]["representative"],rows[0]["id"])
        self.assertEqual(self.client.get("/api/desk").json()["duplicates"],1)

    def test_batch_atomic(self):
        result=self.client.post("/api/bulk-status",json=dict(ids=[self.key,"unknown"],status="resolved"))
        self.assertEqual(result.status_code,404)
        self.assertEqual(self.store.get(self.key)["status"],"open")
        self.assertEqual(len(self.store.get(self.key)["timeline"]),1)

    def test_batch_preserves_notes(self):
        self.store.update(self.key,"open","retain")
        keys=[self.key,self.add(self.raw)]
        self.assertEqual(self.client.post("/api/bulk-status",json=dict(ids=keys,status="resolved")).json()["updated"],2)
        self.assertEqual(self.store.get(self.key)["notes"],"retain")
        self.assertEqual(self.client.get("/api/review").json()["rows"],[])

    def test_restore(self):
        self.decide(self.key,"uncertain")
        backup=self.root.parent/"backup"
        target=self.root.parent/"restored"
        copy_store(self.root,backup)
        self.assertEqual(copy_store(backup,target)["cases"],1)
        self.assertEqual(Store(target).get(self.key)["decision"]["label"],"uncertain")
        with self.assertRaises(FileExistsError):copy_store(backup,target)

    def test_failed_copy(self):
        (self.store.evidence/self.store.get(self.key)["evidence"]["sha256"]).unlink()
        target=self.root.parent/"target"
        with self.assertRaises(ValueError):copy_store(self.root,target)
        self.assertFalse(target.exists())

    def test_conflicts(self):
        self.decide(self.key,"legitimate")
        other=self.add(self.raw)
        self.decide(other,"legitimate")
        self.assertEqual(len(extract(self.root)),1)
        self.decide(other,"phishing")
        self.assertFalse(extract(self.root))
        with self.assertRaises(ValueError):train(self.root)

    @unittest.skipUnless(importlib.util.find_spec("sklearn"),"Optional sklearn")
    def test_experiment_isolated(self):
        for cls in ["legitimate","phishing"]:
            for i in range(12):
                self.decide(self.add(self.raw+f" {cls} number{i}".encode()),cls)
        self.assertEqual(train(self.root)["samples"],24)
        self.assertFalse((self.root/"classifier.json").exists())
        self.assertTrue(list(self.root.glob("experiment-*/metrics.json")))

    def test_refresh(self):
        self.decide(self.key,"phishing")
        rep=self.store.refresh_intel(self.key)
        self.assertEqual(rep["decision"]["label"],"phishing")
        with self.store.connect() as db:
            self.assertNotIn("timeline",json.loads(db.execute("select report from cases").fetchone()[0]))

    def test_foreign_origin(self):
        self.assertEqual(self.client.put(self.base+"/decision",headers={"Origin":"https://example.org"},json={"label":"legitimate"}).status_code,403)
