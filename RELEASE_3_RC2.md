# MailEvidence 3.0 RC2

## Upgrading RC1 on Kali

Stop the server and any other case writers. Keep space for a private copy of the database and its evidence. The update verifies the existing primary SVM, checks changed files, takes a private snapshot before replacing code, runs regression and model tests and prints a source rollback command. Keep the backup private. It includes sensitive messages and a database in plaintext. No new package installation or external lookup is required.

```bash
cd ~/Downloads/MailEvidence
stage=$(mktemp -d) &&
unzip -q ~/Downloads/MailEvidence_v3.0_RC2_Update.zip -d "$stage" &&
./.venv/bin/python "$stage/MailEvidence_32/install.py" &&
./.venv/bin/python -m mailevidence.integrity &&
bash launch.sh
```

Refresh http://127.0.0.1:8765. Expect 3.0.0rc2. To restore RC1 code, stop the server and run the rollback command from this installer in the same project directory. Case updates persist. For data recovery, copy the backup into an unused directory using the snapshot procedure in RELEASE_3_RC1.md. Never overwrite your live database with a running server.

## One acceptance pass

- In Model lab, the four decision counts should sum to the case count. One saved phishing decision among ten cases means nine unreviewed. A resolved case without a decision is still unreviewed.
- Select Check eligible examples. This reads labels and excerpts locally without fitting a model. A history of the exact simulation tag excludes that message hash even if the tag is later removed. The local feedback experiment excludes the bundled sample hashes and matching reviewed excerpts. Conflicting labels are skipped. Decisions remain visible. The separate legacy CSV training command uses its own inputs.
- In Case & evidence, verify the readable decision and status timeline. For an older EML, optionally reanalyze it. This creates one new case with the same evidence digest and a link back. It starts open without labels or notes. Basic mode is the default. Converted or extracted messages with different original hashes require the original container. Keep any edits saved before navigating away.
- Open the PDF export. Expect the risk banner, brief, decision, and tables for available classifier results and coverage. Review the export before sharing. JSON reports include private case information.
- Under Correlation, select a shared indicator and open a linked case. At most 80 groups and 20 links per group appear. Repeated copies can share indicators. This does not establish a common attacker. Integrations now displays recorded verdicts alongside request outcomes.

## Boundaries

This is a single-user local release candidate. Scores and SVM weights are unchanged. No improved false-positive rate is claimed. Decision counts measure workload. A separate evaluation on representative unseen mail is needed before changing classifier thresholds. A test-client deprecation warning may remain. No production certification, independent audit, or hosted deployment is included.
