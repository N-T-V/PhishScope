# MailEvidence 2.3.0 — stability checkpoint

Stop the server before installation or rollback. From the existing 2.2 project root, run the extracted MailEvidence_23/install.py with ./.venv/bin/python. This update expects the installed primary SVM. The combined SVM remains optional. The installer backs up changed source files only, runs the tests with temporary data, and checks a synthetic long message against the local models. Keep the printed rollback command. No schema migration, model replacement, training or provider lookup is required.

## Before starting the server

Run `./.venv/bin/python -m mailevidence.integrity` from the project root with your normal MAILEVIDENCE_HOME setting. This checks existing SQLite integrity, indicator references, case IDs, report readability for triage, indexed scores and levels, and both evidence hashes for each case. It does not modify case records or repair evidence. Exit 0 means no failures detected, 1 means review required and 2 means incomplete. An empty database provides no evidence coverage. Counts may overlap. If checks fail, preserve the data directory and investigate before further upgrades. Do not delete the original files. Matching hashes cannot establish provenance or detect coordinated changes to all copies.

Run `bash launch.sh` after the checks. Open Review queue and confirm both expected models appear and your saved cases are present. A warning counts unreadable reports excluded from the latest 500 active cases. The command checks all cases, including closed ones.

## Limits

Classifier outputs remain advisory. The prior external workload test routed 806 of 920 examples to review. This release leaves those decisions unchanged. Before v3.0, verify a fresh two-sample upload, queue and case views, evidence checks and an export on Kali. Live provider availability, local AI output quality, and detection performance on new mail require separate evaluation. The Starlette test-client deprecation warning remains.
