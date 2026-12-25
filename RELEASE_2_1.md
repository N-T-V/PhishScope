# MailEvidence 2.1.0 · local beta

This patch is for the supplied v2.0 tree with SVM a0397fa9a266. Stop the server before installing or rolling back. From the project root run the staged install.py with the project virtual environment. The printed private backup directory contains rollback.py. Run that file from the same project root with the same Python interpreter to restore the previous code. Keep the backup private. No schema migration or model replacement occurs. Existing reports are assessed on read, with no new scanner runs. Use this rollback before any earlier SVM uninstall.

## Review queue

Look at open and investigating cases in the most recent 500. Priority means at least 50 rule points. Manual review includes 25–49 points, disagreement with a 25-point rule cutoff, an SVM margin within ±0.50, reported scan gaps, or a failed classifier. Routes are advisory. Standard triage is no assurance of safety. Missing models appear in queue health. Scores, predictions and status remain separate. The ±0.50 band is exploratory. Workload counts can overlap. The wider queue includes conflicts outside the band. The 2,000-message study did not measure this queue's actual workload.

Context prompts reflect co-occurrence in the excerpt, including subject or attachment text when available. They cannot establish intent. The VBA filename-only marker carries zero points on new scans. The Office scanner can still raise a macro finding. Existing PDF action checks remain in place. No URL is followed by these additions.

## Local assistant

Use a question to prioritize recorded findings. Ollama selects existing IDs or playbook references when no findings exist. The app constructs the response from stored fields and retains the highest contribution. Unsupported, incomplete and unavailable replies fall back to local rules. This limits free-form Q&A. Do not enter confidential data in questions.

## Optional model experiment

From the project root run .venv/bin/python -u compare_models.py with the original Balanced_Dataset.csv under ~/MailEvidence-Datasets/raw. It uses temporary disk space for the original benchmark split and trains three in-memory SVMs. Calibration uses a template-grouped portion of the original validation split. Compare comparison_raw and comparison_calibrated on the remaining portion. Full validation is provided for baseline reconciliation. Neither test partition is used to fit models. Scores are from a balanced corpus combining spam, scams and phishing. No fresh real-world performance claim is supported. Only aggregate candidates-*.json is retained in ~/MailEvidence-Datasets/evaluation. A new independently labelled collection is still needed before deployment.

Data for the optional study comes from Alhuzali et al., Zenodo 17314806 (CC BY 4.0). No dataset, model weights, credentials or case records are included.
