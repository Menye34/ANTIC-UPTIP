# Shared multi-tool findings pipeline

This branch completes the existing Testing Completion (TC-01–TC-04), Findings
(F-01–F-06), and AI Assistance (AI-01–AI-05) implementation with persisted,
assessment-scoped multi-tool results. It includes the recommendation redesign.

## Processing and classification

1. Existing scanner processors normalize verified output into immutable observations.
2. `finding_adapters.py` registers versioned converters for supported observation
   types. Nikto and OWASP ZAP currently provide issue candidates. DNS metadata,
   HTTP response coverage, and port discovery remain observations, not findings.
3. `findings_pipeline.py` verifies completion, termination, output digest,
   successful processing, assessment/target joins, profile plan, and exact endpoint.
4. Only an exact issue identity, assessment, target and endpoint/path match is
   consolidated. Reviewed plugin/header aliases allow a missing CSP header from
   Nikto and ZAP to share one finding. Similar titles or CWE identifiers alone
   never merge findings. All contributing observation links are retained.
5. Prioritization preserves reported severity. Conflicting reports retain the
   highest reported severity and explicitly require review. ZAP risk and confidence
   remain visible. Nikto observations without reported severity are Unclassified;
   there is no blanket Low classification and no invented CVSS score.

The six display categories are Critical, High, Medium, Low, Informational and
Unclassified. Classification review status is separate from vulnerability
validation. A scanner's confidence or an analyst severity edit does not establish
successful exploitation.

Completion uses the same unique candidate identities as consolidation. Recorded
Observations includes supported verified observations and coverage, Findings is
the consolidated issue count, and Needs Review is the classification review count.
Missing legacy counts display as unavailable rather than zero.

## Adding a tool

Add a trusted output normalizer and a code-owned `Adapter` registration containing
its exact tool, profile, processor name/version, observation type, plan validator,
and converter. Return an explicit stable issue key, title, description, impact,
remediation, security control, observed condition, detected issue, reported severity
(or None), and confidence (or None). Register only reviewed issue equivalences.
The shared grouping, counts, source lists, classification table, evidence,
prioritization, reports and AI context require no tool-specific screen changes.
New execution adapters still need their own authorization and containment tests.
The registry does not load analyst-supplied code or execute scanners.

## Analyst revisions and evidence

The authorized assessment creator can edit severity, impact, remediation and
notes during Finding Review. Severity changes require a reason. PATCH includes
CSRF and an expected revision; stale writes return 409. Revisions append actor,
time, before/after values and justification, and appear in Audit Log. Runtime
permissions and a database trigger prohibit revision UPDATE/DELETE. Original
findings and observations are not overwritten. Notes alone do not resolve an
Unclassified or conflicting classification.

The UI verifies a saved revision by reading it back, and locks an uncertain save
until the finding is reloaded. Original output is loaded on demand through the
existing scoped evidence endpoint and rendered as text. Reports use effective
analyst classification with every verified evidence source. Existing generated
report artifacts remain immutable. AI uses bounded, already-linked evidence,
preferring distinct sources; it discloses omitted context and preserves citations.

## Deployment and verification on Kali

Review local changes before importing; use a separate worktree when local files
are modified. Do not reset or overwrite pending Kali work. Back up the deployment
database before migration, stop active writes during migration, and run:

```bash
PYTHONPATH=backend .venv/bin/python -m alembic -c backend/alembic.ini upgrade 0037
```

Restart the API after migration. This change does not alter scanner activation
settings, enable new scans, or require a worker privilege change. Migration 0037
follows the existing 0035/0036 audit migrations. Automatic downgrade is disabled
because removing classifications or revision history would lose audit information.

**Completed historical assessments keep their original completion receipts and
stored classifications. This migration does not backfill missing ZAP findings or
silently reprocess an assessment already in Finding Review.** Use a new authorized
assessment to validate the new pipeline; any historical reprocessing needs a
separate audited workflow rather than rewriting the old receipt.

Verification performed here uses synthetic scanner output in an isolated,
explicitly marked PostgreSQL 16 test database. It does not access the operational
Kali database or contact scan targets. The integration tests cover exact cross-tool
consolidation, evidence retrieval, completion counts, scoped/digest-verified reads,
revision permissions, CSRF, stale writes, append-only enforcement, notes, AI source
context and HTML/PDF/DOCX rendering. Kali scanner containment acceptance is
unchanged and is not rerun by these database tests.

## Validation record

- 438 backend tests passed across shared findings, AI context/routes, completion,
  reports, Nikto, ZAP, DNS and UDP integration contracts.
- All 483 frontend tests passed; production TypeScript/Vite build passed.
- Focused lint on new/changed service and test files passed. Repository-wide lint
  still reports 17 errors and 4 warnings in existing dashboard/report effects and
  unused test parameters; FindingsPage has the same 4 errors/4 warnings as its
  base version. These pre-existing issues were not suppressed.
- Fresh migration through 0037 and append-only SQL trigger/permissions were
  verified in isolated PostgreSQL. Reports rendered successfully in all 3 formats.
- Live browser visual verification was unavailable because this environment's
  Chromium launcher has no installed browser binary. Component tests verify the
  Figma-derived states and interactions; no pixel-perfect browser claim is made.

## Qualification/report correction (v2)

A scanner test ID or CVE reference alone no longer promotes a Nikto observation
into a finding. CGI directory existence, server banners, and header guidance stay
available as observations. Reviewed missing-header and actual directory-listing
rules remain eligible. Missing HSTS on an HTTP endpoint is not promoted by a
fallback rule. Supporting facts are preserved, not deleted or assigned Low.

Scanner HTML descriptions/solutions become inert readable text. Reports include
per-source reported severity/confidence and classification-review information.
The six-row PDF chart now allocates height dynamically; heading spacers retain
keep-with-next behavior. HTML print styles keep the chart together.

No new database migration is required beyond 0037. New assessments use the v2
candidate rules. Existing completed findings/receipts are historical and are not
automatically removed. Generate a new report to see presentation corrections;
previously generated artifacts remain unchanged. Validate on a new authorized
assessment rather than deleting old findings or rewriting completion receipts.

Regression verification: 137 backend tests and 65 focused frontend tests passed.
All six severity categories (including High and Critical) render through HTML,
PDF and DOCX. A synthetic six-severity PDF was rendered and its chart inspected.
