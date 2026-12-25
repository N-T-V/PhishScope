# MailEvidence 3.0 RC1 · Kali upgrade from 2.3

Stop the local server and other writers. Use the original virtual environment. The installer checks the primary SVM, saves changed source files, runs regression tests and creates a private, verified copy of the case database and referenced evidence. The copy contains sensitive material in plaintext. Keep it private. Allow enough disk space for a second copy of your case store.

```bash
cd ~/Downloads/MailEvidence
stage=$(mktemp -d) &&
unzip -q ~/Downloads/MailEvidence_v3.0_RC1_Update.zip -d "$stage" &&
./.venv/bin/python "$stage/MailEvidence_30/install.py" &&
./.venv/bin/python -m mailevidence.integrity &&
bash launch.sh
```

Open http://127.0.0.1:8765 and refresh the tab. Expect version 3.0.0rc1. A Starlette test client deprecation warning may still appear.

## Acceptance checks

1. Confirm your existing cases and both model identifiers in Model lab. Activity shows the most recent seven dates with analyses in UTC. Click a day or a risk level to explore.
2. Upload both bundled EML samples together. Review queue groups active copies with equal message hashes, routes, scores, reasons and predictions. Turn grouping off to see individual cases. Grouping is limited to the latest 500 active cases. All records remain available individually. The investigations list shows up to 200 search results.
3. On a fresh sample, open Case & evidence. Record a label and tag, verify the hashes and confirm the timeline. Export HTML and PDF. Check the label and brief. A saved decision and case status are independent. Status changes apply only to selected rows. Save notes before navigating away.
4. Confirm label counts in Model lab. Labels can be revised and previous decisions stay in the timeline. Avoid including sample cases in training by setting their labels back to unreviewed. No automatic retraining occurs.
5. With a local-only Ollama instance, optionally ask the assistant to prioritize findings. The brief is derived from case records. External indicator lookups still require approval. Check provider history after any approved batch.

## Local data recovery

The installer prints the private backup path and the source rollback command. Stop the server before rollback. Restoring code leaves later cases in place. Decisions use the existing audit table, with no schema migration. To test recovery in a separate directory, run these commands while RC1 is installed. Replace BACKUP with the printed path.

```bash
./.venv/bin/python -m mailevidence.snapshot --source "BACKUP/cases" "$HOME/MailEvidence-restored"
MAILEVIDENCE_HOME="$HOME/MailEvidence-restored" ./.venv/bin/python -m mailevidence.integrity
```

For a new verified snapshot, use `./.venv/bin/python -m mailevidence.snapshot "$HOME/MailEvidence-snapshot-01"`. Choose an unused directory. These snapshots exclude credentials, models, training data and unreferenced files. Preserve those separately. Keep backups off the public repository.

## Evaluation limits

The existing score, routing thresholds and SVM weights are unchanged. The external 920-message diagnostic previously routed 806 for review. Grouping can simplify repeat submissions but cannot correct classification errors. Performance on new campaigns is unverified.

Optional `./.venv/bin/python -m mailevidence.lab` trains an isolated logistic regression candidate on labelled subjects and excerpts after deduplication and conflict exclusion. It requires scikit-learn and at least ten unique examples per class. The random split is exploratory. Keep independent evaluation data separate. Experiment folders contain sensitive vocabulary. No automatic deployment. The legacy train-ml command writes classifier.json and would override SVM selection, so avoid it when using this configuration.
