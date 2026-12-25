# Architecture

Source bytes → bounded intake → MIME parser → header/auth claims, URL/HTML/text inspection, attachment static inspection → deduplicated indicators and finding rules → local intel matching → case risk and evidence preservation → dashboard/CLI/API/export.

The original content-addressed blob is kept separately from any converted or extracted message representation. SHA-256 identifies each blob. The case stores both digests; MSG conversion is lossy and does not imply exact reconstruction of original headers. MBOX extraction preserves the container separately.

Default online state: **no external communication**. Optional DNS, provider lookups, IMAP and localhost model generation require explicit action. No URL found in a suspicious email becomes a network target.

Data model:
- cases: subject/sender, risk, status, notes, report JSON
- indicators: unique type/value per case, provenance in report
- intel: source, verdict, details and update time
- audit: ingest/update event metadata
- provider_cache/provider_usage: lookup budgets, cached responses

Case correlation uses exact shared URLs or SHA-256 hashes. Such matches indicate possible related artifacts and need analyst validation. No campaign attribution is inferred.

Risk: deterministic rule weights capped per rule family and globally. The experiment module for ML is isolated from the live score. Test datasets are synthetic and are not adequate to calibrate real-world accuracy.

REST API: /api/analyze, /api/overview, /api/cases, /api/cases/{id}, /api/cases/{id}/verify, /api/cases/{id}/refresh-intel, /api/cases/{id}/export/{format}, /api/indicators, /api/status, /api/lookup, /api/cases/{id}/ai. Local API reference is available at /docs.
