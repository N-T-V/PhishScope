# MailEvidence 2.0 · Kali upgrade

Stop the old server with Ctrl+C and close other MailEvidence processes. Keep your original ZIP and an independent private backup of your evidence directory. The source ZIP excludes evidence, the database, dependencies and keys. Use the update ZIP for the exact v1 backup with both patches applied. Use the full ZIP for a separate installation.

## Upgrade the tested checkout

Run in Bash. Keep the updater separate from the checkout.

```bash
cd ~/Downloads/MailEvidence
stage=$(mktemp -d)
unzip -q ~/Downloads/MailEvidence_v2.0_Update.zip -d "$stage" &&
  ./.venv/bin/python "$stage/MailEvidence_Update/upgrade.py" &&
  bash launch.sh
```

The updater verifies changed source files against the baseline, saves copies of replaced files and a SQLite snapshot in a private sibling directory, runs tests against temporary storage and rolls source files back on a caught failure. The snapshot contains private investigation data. Keep it private. A new history table and index are created when the app first accesses the database. Existing evidence and notes remain in place. The default root is ~/.mailevidence. Export MAILEVIDENCE_HOME before upgrading if you changed that root. Do not install onto a running server.

In a browser open http://127.0.0.1:8765 and hard refresh once. Confirm version 2.0.0. Open a previous case and use Case & evidence → Verify local evidence SHA-256. Analyze a fresh copy of a sample for v2 findings. Previous reports remain snapshots. Refresh local matches explicitly to update intelligence. Compare the PDF title-only fixture again with deep mode on. Expect zero points from that keyword and its matching local YARA rule.

## Separate installation

Extract the full ZIP in an empty directory. From MailEvidence, run bash setup.sh. For a separate trial, run MAILEVIDENCE_HOME="$PWD/data" bash launch.sh. Existing keys are sourced from your own trusted ~/.config/mailevidence/keys.env with permissions 600. Do not source third-party shell files. Skip the launcher and use .venv/bin/python -m mailevidence serve for a shell without saved credentials. Install optional dependencies as described in README. A full install does not include system scanners.

## Rollback

Stop the server. Extract your original v1 source backup into a fresh folder. Rebuild the virtual environment there. The schema extension is additive. Test with a copied data root first. If recovery is necessary, copy evidence and the private database snapshot into a separate new root. Never overwrite live data or mix SQLite journal files from different copies. The snapshot predates any new investigations.

## Optional local intelligence

- Ollama is opt-in. Configure the Ollama server with OLLAMA_NO_CLOUD=1, restart it, then run ollama pull qwen2.5:3b once. Choose an installed local tag in Case & evidence. Use a smaller tag if memory is tight. The assistant retrieves up to three entries by keyword from mailevidence/playbook.json. Each question stands alone. No message bodies, file contents or previous case text are automatically supplied. Questions are sent as typed. Keep sensitive data out of questions. No AI output changes scores.
- To train the experimental local classifier run .venv/bin/python -m mailevidence train-ml labeled.csv after installing scikit-learn. Use licensed data with text,label columns and at least 10 unique rows per class, legitimate and phishing. This replaces classifier.json in the data directory with numeric weights and vocabulary from the training split. Vocabulary can contain sensitive tokens. Keep it private. Rename the file to disable inference. New cases show a separate uncalibrated score. Never use it to close cases automatically.
- Optional MalwareBazaar accepts only an approved SHA-256 and its own MALWAREBAZAAR_AUTH_KEY. Existing four keys still work without it. No sample download. Provider terms apply. ClamD is opt-in via MAILEVIDENCE_CLAMD=1 with a working local clamdscan installation. The normal scanner is the fallback.
- Current bases for trust remain stored claims and optional current DNS checks. Re-evaluate old samples through a fresh import. No automatic reinterpretation of historical headers.
