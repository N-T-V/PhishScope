# PhishScope

**AI-assisted phishing detection, email forensics and threat intelligence**

A local-first, defensive email investigation workbench designed for cybersecurity analysts, SOC workflows and digital-forensics research. PhishScope turns exported email files into structured, reviewable investigations, with evidence preservation, explainable findings, indicators of compromise and report exports.

**Core application:** 3.0.0 (previously MailEvidence) · **AI research:** experimental · **License:** MIT (original source)

> This is a single-user portfolio and research project, not a certified or production-ready email security gateway. A low risk score does not prove that an email is safe. Review findings before taking action.

The repository is branded PhishScope; the existing Python package and CLI retain the name `mailevidence` for compatibility. The installed dashboard may still show MailEvidence. Existing release documents, including [version 3 upgrade and recovery notes](RELEASE_3.md), retain their historical names.

## Project highlights

- **Email forensics:** parse MIME messages, investigate headers and authentication claims, and extract indicators.
- **Threat analysis:** inspect links and attachments without automatically opening them; optionally query approved reputation providers.
- **Evidence management:** preserve original messages, verify hashes and maintain an investigation history.
- **Analyst reporting:** export structured findings, reports and redacted SIEM events.
- **AI research:** evaluate machine learning for phishing classification and investigate false alarms and generalization.
- **Privacy-first operation:** run the core locally without mandatory cloud services, paid APIs or bundled model weights.

## Architecture

```text
Authorized email export
         |
         v
Email parsing and evidence preservation
         |
         +-- Header and authentication analysis
         +-- Content and indicator extraction
         +-- Static attachment inspection
         +-- Optional reputation lookups (explicit consent)
         |
         v
Explainable findings and analyst review
         |
         v
Local case history | Reports | SIEM export
```

Optional local AI and experimental machine learning provide advisory assistance. They do not replace forensic evidence, establish sender identity or automatically clear an email.

## Quick start (Kali Linux)

Requires Python 3.10 or newer, a terminal, and an existing internet connection for initial dependency installation. The core runs offline after installation. The dashboard uses original HTML/CSS/JavaScript rather than React so you do not need Node.js or a frontend build step.

```bash
git clone https://github.com/N-T-V/PhishScope.git
cd PhishScope
bash setup.sh
source .venv/bin/activate
python -m mailevidence serve
```

If you are upgrading an existing MailEvidence installation, enter its existing project directory instead of cloning again and follow [RELEASE_3.md](RELEASE_3.md).

If virtual environment creation fails because the venv package is missing, install it with your distribution's package manager (for Kali/Debian: `sudo apt install python3-venv`) and try again. Never run PhishScope as root.

Open **http://127.0.0.1:8765** in your browser. Select the synthetic `samples/benign.eml` and `samples/suspicious.eml`, leave optional static scanners unchecked on the first run, and click **Start analysis**. They are deliberately inert educational examples using reserved example domains.

Stop the server with Ctrl+C.

Alternative manual installation:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m mailevidence doctor
python -m mailevidence serve
```

Setup requires one-time package downloads. Software is free; storage, electricity and internet use are ordinary local costs. Use a supported Python release; compatibility on every Kali/Python combination is not certified.

## Features

| Component | Status |
|---|---|
| Original CLI / REST API / dashboard | Implemented |
| EML, raw MIME and plain exported RFC822 files | Implemented and tested |
| Batch uploads and MBOX import | Implemented and tested |
| Outlook MSG import | Optional extract-msg adapter; not live-tested in build environment |
| MIME decoding and header forensics | Implemented |
| Received route claims, IPs, sender/reply-to/domain discrepancies | Implemented |
| Reported SPF/DKIM/DMARC, exact claimed identifier alignment | Implemented; headers are not authenticated merely because an authserv ID matches |
| Current DKIM DNS verification and DNS record snapshot | Optional dkimpy/dnspython; not historical SPF/DMARC revalidation |
| URL extraction, defanging, link mismatch, lookalike sender, IP/IDN/shortener flags | Implemented |
| Social engineering/BEC indicators | Implemented as English heuristic rules, not a trained classifier |
| Attachment hashes, signature identification, misleading extensions, ZIP metadata | Implemented |
| PDF markers, static PDF/PE/image metadata | Lightweight markers implemented; optional parsers in a bounded subprocess |
| ClamAV, YARA, oletools, QR and OCR | Optional local command adapters; missing tools explicitly reported |
| IOC extraction and SQLite investigation history | Implemented |
| Evidence preservation and SHA-256 verification | Implemented |
| Case status, notes, audit events, IOC correlation | Implemented |
| Local reputation feed import and refresh | Implemented |
| VirusTotal hash, AbuseIPDB public IP, URLhaus URL, urlscan.io domain lookups | Opt-in adapters; mock-tested core request policy; live keys required |
| PhishTank, OTX, ThreatFox or other intelligence | Import normalized CSV from an authorized source; no native connection |
| Explainable heuristic risk score | Implemented; not calibrated |
| HTML, JSON, PDF, IOC CSV and redacted SIEM JSONL export | Implemented and tested |
| Read-only IMAP mailbox collection/polling | Optional authorized-mailbox adapter; not live-tested |
| Local AI summary | Optional Ollama; local questions and structured findings; not live-tested |
| ML evaluation | Experimental labeled CSV evaluation and explicit train-ml. No weights bundled |
| Containerization | Dockerfile provided; not built in this environment |
| Dynamic malware detonation | Deliberately excluded |
| Multi-user authentication/RBAC and centralized deployment | Not implemented; localhost-only local analyst workbench |

## CLI

All Python commands below assume the virtual environment is active.

```bash
python -m mailevidence doctor
python -m mailevidence analyze samples/benign.eml samples/suspicious.eml
python -m mailevidence cases
python -m mailevidence show CASE_ID
python -m mailevidence verify CASE_ID
python -m mailevidence export CASE_ID html report.html
python -m mailevidence export CASE_ID pdf report.pdf
python -m mailevidence export CASE_ID json report.json
python -m mailevidence export CASE_ID csv indicators.csv
python -m mailevidence export CASE_ID jsonl siem-event.jsonl
```

Replace CASE_ID with a case ID returned by the analyze or cases command. You can use an isolated data directory:

```bash
python -m mailevidence --data-dir ./data analyze samples/suspicious.eml
python -m mailevidence --data-dir ./data serve
```

The default data directory is `~/.mailevidence`. It holds original and derived evidence files in SHA-256-addressed storage and a SQLite database containing reports, metadata, case notes, local threat intelligence and an audit table. Treat this directory as confidential. The app intentionally does not provide an attachment-open button or a raw file-download route. Back up the data directory with appropriate file permissions.

## Optional offline static tools

NumPy, machine learning, AI, network lookups and malware tools are **not required** for the default analysis mode.

On Kali/Debian, review dependencies before installing these packages (package names may vary by release):

```bash
sudo apt install clamav yara tesseract-ocr zbar-tools libmagic1
source .venv/bin/activate
python -m pip install -r requirements-forensics.txt
python -m mailevidence doctor
```

ClamAV needs an initialized signature database; follow its distribution's documented update process (normally FreshClam). Review third-party rules and keep the tools up to date. Tool binaries are detected individually. Even a successful scan with no hits is not proof the email is safe. Deep static inspection may be slow on older laptops; start with one small email.

```bash
python -m mailevidence analyze samples/suspicious.eml --deep
```

In the dashboard, check **Enable optional static scanners** before analyzing. Archive inspection reads metadata, never extracts archives to the filesystem. QR contents and OCR text are treated as inert text; links are never automatically opened. Some PDFs, archived files, encrypted documents or embedded objects may not be fully decoded. Optional parser subprocesses have timeouts; these protections do not constitute a malware sandbox.

## Optional intelligence

### Local feed import (no API)

CSV schema: `type,value,source,verdict,detail`. Supported types: url, domain, ip, email, md5, sha1, sha256. Verdicts: malicious, suspicious, benign, unknown. Use only data you are permitted to store and process; review provenance and age.

```bash
python -m mailevidence import-intel samples/intelligence.csv
python -m mailevidence refresh-intel CASE_ID
```

The sample feed is **synthetic** and demonstrates matching only. Do not treat these example domains as real threat indicators. Convert licensed feeds into this schema and import them locally; the software does not automatically subscribe to or download feeds.

### External passive lookup (explicit consent)

Set the required environment variable privately, for example from your shell; never save API keys in Git. The app reads environment variables, not the .env.example file automatically.

| Provider | Env variable | Accepted data |
|---|---|---|
| VirusTotal | VT_API_KEY | MD5, SHA-1, SHA-256 hash only |
| MalwareBazaar | MALWAREBAZAAR_AUTH_KEY | SHA-256 lookup only |
| AbuseIPDB | ABUSEIPDB_API_KEY | Globally routable public IP |
| URLhaus | URLHAUS_AUTH_KEY | URL (no userinfo/query allowed) |
| urlscan.io | URLSCAN_API_KEY | Domain search only (existing scans) |

The dashboard contains a lookup form. Only the specific approved indicator is sent to a fixed provider endpoint. No automatic URL navigation, submission for new scans, or email/attachment upload. Even a hash, domain or path might be confidential: approve only non-sensitive values. Provider terms and free quotas are subject to change. VirusTotal public API has noncommercial/business restrictions; review terms before use. The project applies its own request budgets, pacing and provider-specific caching. Failed or unknown queries are not clean verdicts. Refresh an existing case's local reputation after a lookup to apply a stored match.

Provider references (official docs; no API credentials included):

- <https://docs.virustotal.com/reference/file-info>
- <https://docs.virustotal.com/reference/public-vs-premium-api>
- <https://docs.abuseipdb.com/api/v2>
- <https://urlhaus.abuse.ch/api/>
- <https://github.com/abusech/URLhaus/blob/master/lookup_url.py>
- <https://docs.urlscan.io/apis/urlscan-openapi/search>

```bash
python -m mailevidence lookup virustotal sha256 REPLACE_WITH_NON_SENSITIVE_HASH --consent
python -m mailevidence dns example.org --consent
python -m mailevidence analyze samples/suspicious.eml --verify-dkim
```

The last two commands may query DNS if dependencies/signatures are present. DKIM verification uses current DNS; SPF and DMARC delivery decisions cannot be reliably recreated without trustworthy SMTP session context and historical DNS information. The app's exact-match alignment display is not a replacement for full organizational-domain/public-suffix alignment.

### Optional local AI and ML

Install Ollama using the official local installation instructions and download a compatible model separately, for example a small Qwen model. Start Ollama on its local default port. The app sends your question, matching local playbook notes, finding IDs, points and counts to **127.0.0.1:11434** — not raw message bodies, secrets or attachments.

```bash
python -m mailevidence ai CASE_ID --model qwen2.5:3b
```

Model output is advisory and cannot alter the stored score. No paid API is required. RAM requirements vary by model and quantization.

For an experimental supervised text classifier, prepare your own authorized labeled CSV with `text,label`, where label is `legitimate` or `phishing`:

```bash
python -m pip install scikit-learn
python -m mailevidence evaluate-ml labeled.csv
```

The evaluation removes exact duplicate messages and uses TF-IDF/logistic regression on a held-out random split. It does not train a production model or enable the model inside the scoring engine. Use campaign-separated, time-separated datasets and calibration before considering deployment.

### Authorized mailbox monitoring

The IMAP collector uses TLS and read-only folder selection and BODY.PEEK, checks message size, deduplicates evidence, and never sends/deletes email. Supply an account you own or are authorized to monitor, and set IMAP_PASSWORD privately. Some providers require an app password or OAuth; this implementation only supports password/app-password login. No OAuth provider integration yet.

```bash
python -m mailevidence mailbox --host imap.provider.example --user your-account@example.org --limit 10 --consent
```

Add `--interval 300` for polling every five minutes. Ctrl+C stops polling.

### SIEM integration

The JSONL export uses a compact event schema containing case ID, risk, hash, rule codes, and indicator count. It intentionally omits raw email content and raw IOC values. Wazuh and similar SIEMs can collect JSON lines from a monitored file. See `docs/SIEM.md` for a local collector example. Direct authenticated SIEM push is not provided.

## AI research and evaluation

Separate local research experiments investigated a static supervised classifier, a fine-tuned ModernBERT phishing classifier, a frozen ModernBERT encoder with a semantic classification head, and learned/decision-level model combinations. These experiments are not the same as the default forensic risk score. The public-source installation does not include private trained weights, numerical caches, actual mailboxes or external dataset archives.

### Reported benchmark results

The following are historical research results, supplied by the project's local evaluation runs. They are not fresh tests of this source release.

| Evaluation cohort | Emails | Combined research accuracy |
|---|---:|---:|
| Reused development cohort | 696 | 95.98% |
| Reused regression cohort | 318 | 96.86% |
| Historical external archive | 298 | 61.07% |
| NEST synthetic enterprise simulation | 145 | 48.28% |

The external archive used historical phishing messages and legitimate announcement proxies, with known-text overlap removed. It is not a representative live inbox. The NEST result is a synthetic, body-based stress test. The lower external scores demonstrate that strong results on reused data did **not** establish dependable generalization.

The next research stage is to improve data diversity, validate across independent sources, compare model candidates, and evaluate accuracy, phishing recall, legitimate-email false alarms and uncertainty. A later quality-lab attempt stopped at the training-data availability gate; no replacement model was trained or deployed. There is no verified 95% real-world accuracy claim.

## Testing

```bash
source .venv/bin/activate
python -m unittest discover -s tests -v
```

See TEST_REPORT.md for the verification performed in the development environment. No external API or mailbox is contacted by the automated suite.

## Deployment

Keep the server bound to localhost. It does not include multi-user login or role-based access. Do not publish this app to the internet or place it behind an unrestricted reverse proxy. Docker packaging is optional and requires a local Docker installation; build/run instructions are in docs/DEPLOYMENT.md.

## Risk scoring

Findings include evidence, a detection code, severity and recommended actions. The risk score is an explainable prioritization heuristic, not a calibrated probability of phishing. Auth headers, routing claims, sender identity, reputation and attachment markers can be incorrect or incomplete. Missing coverage is explicitly indicated where available.

## Source layout

```text
PhishScope/
├── mailevidence/
│   ├── engine.py           # Parser, header/auth/IOC orchestration
│   ├── content.py          # Inert HTML, URL and text heuristics
│   ├── attachments.py      # Static file inspection and scanners
│   ├── static_worker.py    # Optional parser worker
│   ├── storage.py          # Evidence and case database
│   ├── intelligence.py     # Feed and provider management
│   ├── reports.py          # Exports
│   ├── api.py              # Local REST API
│   ├── static/             # Original web dashboard
│   ├── rules/              # Illustrative YARA rules
│   ├── ai.py / ml.py       # Optional assistive intelligence
│   ├── monitor.py          # Authorized mailbox collection
│   └── __main__.py         # CLI
├── samples/                # Inert synthetic examples
├── tests/                  # Automated tests
├── docs/                   # Architecture, security, deployment
├── setup.sh
└── README.md
```

## Project status and roadmap

**Implemented:** local investigation workflow, case management, evidence verification, reporting and optional forensic/intelligence adapters.

**In progress:** AI generalization research, training-data quality and improved analyst triage.

**Not yet production-ready:** independent real-world classifier validation, multi-user access control and centralized deployment.

See [architecture](docs/ARCHITECTURE.md), [security guidance](docs/SECURITY.md), [deployment](docs/DEPLOYMENT.md), [SIEM integration](docs/SIEM.md) and the [historical roadmap](ROADMAP.md).

## Responsible use

Analyze only emails that you are authorized to process. Do not commit API credentials, actual email evidence, mailbox contents, private trained model artifacts or licensed dataset archives. Samples in this repository are described as synthetic in the original documentation; verify their contents and provenance before public release. Keep the service local, and treat optional external lookup values as potentially sensitive.

## License

Original implementation offered under MIT; integrated third-party tools and datasets remain under their respective terms. No code, assets or sample fixtures from the reference EmailAnalyzer repository were copied into this project.
