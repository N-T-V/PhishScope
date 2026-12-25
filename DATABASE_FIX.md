# MailEvidence SQLite cleanup patch (for version 1.0.0)

Updates one complete source file and adds two regression tests. Existing case records, evidence, settings and schema are unchanged.

The original Store.connect() used SQLite's transaction context manager, which commits or rolls back but does not close the connection. Python 3.14 exposed this with ResourceWarning. The new context manager wraps the transaction in try/finally and closes on success or failure.

Apply only to the original v1.0.0 source (or compare your modified storage.py first). Stop the running server. Back up the current source file before replacing it. Unzip this update into the existing MailEvidence repository root and run the test suite. Expected: 33 tests. The separate Starlette HTTPX test-client deprecation warning is not resolved by this update.

Verified under Python 3.12 in the development environment. User-side Python 3.14 verification is still pending.
