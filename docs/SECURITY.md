# Security model and limitations

MailEvidence is a single-user, localhost-only, defensive analyst workstation. It is not a hardened network service, fully isolated malware sandbox, or a substitute for an incident response process.

## Controls implemented
- Inert standard-library HTML parsing; no rendering of email HTML and no remote image loads.
- URL strings are defanged in IOC views and reports; no browsing or automatic URL expansion.
- File extension checks, bounded input size, number of MIME parts, attachments and extracted content.
- ZIP central-directory metadata only; no archive extraction or execution.
- Optional scanners are invoked with generated temporary file paths and no shell, timeouts, and a bounded metadata worker. There is no guarantee against vulnerabilities in installed parsers.
- SQLite parameterized queries. UUID case identifiers. Content-addressed evidence with SHA-256 integrity checking.
- Default private local storage permissions for newly created directories and evidence files. Preexisting filesystem permissions remain the operator's responsibility.
- Cross-origin/Host checks, content security policy and no-store responses. The browser never receives original executable files from the API.
- No external submissions. Fixed endpoints for opt-in passive provider lookups. Query-string/userinfo URLs are not sent to URLhaus. Paths can still contain private information.
- Local model only receives structured labels, recommended actions, counts. No model tool execution.
- Evidence hashes are content identifiers, not proof of sender/source. MD5/SHA-1 are included only for intelligence compatibility; SHA-256 is used for integrity.
- The sample YARA rule for EICAR-like test markers is illustrative and not an assertion that a file is actual malware.

## Operator responsibilities
Use up-to-date dependencies. Run as non-root, preferably in a dedicated isolated test environment when analyzing untrusted real data. Do not detonate files, mount a production mailbox in a public server, or publish private case data. In production or multi-user situations, additional authentication, authorization, signed audit storage, per-case access, quotas, secure retention/deletion, backups, TLS, sandboxed worker processes, parser fuzz testing, independent security assessment and incident-response controls are required.

## Remaining gaps
No general-purpose process sandbox or hardened resource isolation for all parsers. A deeply nested/malformed MIME, PDF or image can still exhaust resources or trigger a bug in third-party software. Store originals are not encrypted automatically. The audit log is local and editable by its owner, not immutable or legally certified chain-of-custody. No authentication for local operating-system users with access to the server. No remote access. No calibrated classifier or real-world detection-performance claim. Historical SPF verification is not attempted. An authserv ID configured by the operator alone does not prove trustworthy provenance.

## Reporting a bug
Reproduce using a synthetic sample where possible. Do not publish real emails, sensitive indicators, credentials or live malware in GitHub issues.
