# Release gates

1. Validate on Kali with the installed tools, including ClamD, scanners, authentic MSG and benign VBA files. Confirm YARA compilation and compare scan latency. Test light/dark modes, desktop and mobile. Recheck all provider quotas with approved public indicators.
2. Collect licensed, independently labeled email samples. Measure false-positive rate, precision and recall on time- and campaign-separated data. Test OCR noise and multilingual cases. Review interactions among unrelated and correlated findings.
3. Validate optional local models, memory usage, IMAP and SIEM ingestion. Add user-curated playbook search and richer campaign timelines. Current correlation identifies shared indicators only.
4. Further isolate parsers, limit whole-job resources and audit dependencies before handling sensitive cases. No multi-user access control, production sandbox, full historical SPF/DMARC, direct SIEM push, automatic mailbox remediation or production model is included. Validate Ubuntu and Windows separately. The Bash launcher targets Linux.
