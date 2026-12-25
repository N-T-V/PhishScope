"""Regression tests for the explicit SQLite connection lifetime."""
import sqlite3
import tempfile
import unittest
from mailevidence.storage import Store

class ConnectionLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(self.temp.name)

    def test_committed_connection_closes(self):
        with self.store.connect() as connection:
            connection.execute(
                "INSERT INTO audit(event,case_id,created,detail) VALUES(?,?,?,?)",
                ("test", "case", "2026-12-22", "commit")
            )
            self.assertEqual(connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        with self.assertRaises(sqlite3.ProgrammingError):
            connection.execute("SELECT 1")
        with self.store.connect() as another:
            self.assertEqual(another.execute("SELECT COUNT(*) FROM audit").fetchone()[0], 1)

    def test_exception_rolls_back_and_closes(self):
        with self.assertRaisesRegex(RuntimeError, "forced rollback"):
            with self.store.connect() as connection:
                connection.execute(
                    "INSERT INTO audit(event,case_id,created,detail) VALUES(?,?,?,?)",
                    ("test", "case", "2026-12-22", "rollback")
                )
                raise RuntimeError("forced rollback")
        with self.assertRaises(sqlite3.ProgrammingError):
            connection.execute("SELECT 1")
        with self.store.connect() as another:
            self.assertEqual(another.execute("SELECT COUNT(*) FROM audit").fetchone()[0], 0)

if __name__ == "__main__":
    unittest.main()
