import tempfile, unittest
from pathlib import Path
from fastapi.testclient import TestClient
from mailevidence.api import create_app
from mailevidence.service import ingest
from mailevidence import __version__

class Release(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        app = create_app(Path(temp.name))
        self.store = app.state.store
        self.client = TestClient(app)
        self.addCleanup(self.client.close)

    def test_icon(self):
        icon = self.client.get("/favicon.ico")
        self.assertEqual(icon.status_code, 200)
        self.assertEqual(icon.content, self.client.get("/static/mark.svg").content)
        self.assertIn("/static/mark.svg", self.client.get("/").text)

    def test_version(self):
        self.assertEqual(self.client.app.version, __version__)
        self.assertIn(__version__, self.client.get("/").text)

    def test_duplicate_vs_shared_domain(self):
        for body in ("Meeting", "Meeting", "Invoice"):
            raw = ("From: team@example.org\nSubject: Project\n\n"+body).encode()
            ingest(self.store,raw,"sample.eml")
        groups = self.client.get("/api/workspace").json()["groups"]
        domain = next(g for g in groups if g["type"]=="domain")
        self.assertEqual((domain["cases"],domain["messages"]),(3,2))
        digest = next(g for g in groups if g["type"]=="sha256")
        self.assertEqual((digest["cases"],digest["messages"]),(2,1))
