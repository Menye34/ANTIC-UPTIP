# UDP integration candidate — verification record

Base: `7bdaa2f3d6a38ab48557ee8af168758a7a657e9c`. Branch:
`feat/nmap-capability-expansion`. This is a validation candidate, not a claim of
completed Kali live relay or PostgreSQL acceptance. No operational activation.

## Results

- Focused UDP/TCP/DNS/Nikto, execution and completion regressions: **331 passed,
  149 skipped, 2 warnings**. Skips require disposable PostgreSQL or explicit Kali
  containment/scanner opt-in. Warnings: Starlette httpx deprecation and existing
  TestingCompletionEvent pytest collection warning.
- New UDP contract/dispatch/normalization/handshake tests: **57 passed, 7 database
  tests skipped**; live relay acceptance is an additional explicitly gated skip.
- Focused frontend on the actual worktree: **109 passed, 5 files**.
- Full frontend on an isolated checkout of committed source plus only these
  frontend changes: **382 passed, 19 files**. TypeScript and Vite build passed.
  This deliberately excludes the user's pending report/dashboard implementation,
  whose extra pdfjs/docx-preview dependencies are unavailable here.
- ESLint on all five changed frontend files passed. Repository-wide lint reports
  **8 errors and 4 warnings**, all in unchanged FindingsPage, ReportContainer,
  ReportPreviewContainer and TestingPage.test files. No rules were disabled.
- Python compilation and git diff whitespace checks passed. Alembic has one head,
  `0034`; offline SQL generation for `0033:0034` passed. No database connected.
- Full backend collection including pending report work failed for missing
  `python-docx`. A retry excluding that pending preview test yielded **701 passed,
  405 skipped, 82 setup errors, 2 warnings** before the last 8 pure UDP tests were
  added. Setup errors were 48 missing `jinja2`, 31 missing application database
  configuration and 3 Settings validation errors for missing database_url. This
  is **not** a passing full-backend result; settings/fixtures were not weakened.

## Remaining gates

- Real PostgreSQL upgrade, trigger enforcement, rollback/downgrade refusal and
  seven new database integration cases on a marked disposable PostgreSQL18.4
  database. SQL generation is not evidence that DDL executed correctly.
- New live relay acceptance on Kali, then existing isolated gateway/containment
  acceptance. The accepted isolated fixture does not validate the new relay.
- Browser review of Start and the UDP Port/State drawer. No Figma conformance
  claim is made without actual visual acceptance.
- Separate operator deployment/activation review after those gates pass.

All 40 archived pending user files were compared byte-for-byte and preserved.
They are excluded from this task commit. No historical migration, operational
database, systemd unit, active worker or external network target was modified.
The existing runtime database privileges, completion policy, review history and
Nikto activation state are unchanged.

## Changed files

- `backend/app/assessment_readiness.py`
- `backend/app/assessment_start.py`
- `backend/app/baseline_maintenance.py`
- `backend/app/baseline_scheduling.py`
- `backend/app/dispatch_verification.py`
- `backend/app/execution_worker.py`
- `backend/app/nmap_adapter.py`
- `backend/app/nmap_profiles.py`
- `backend/app/nmap_udp_adapter.py`
- `backend/app/nmap_udp_profile.py`
- `backend/app/scheduling_policy.py`
- `backend/app/service_discovery.py`
- `backend/app/tool_adapter_registry.py`
- `backend/app/udp_discovery.py`
- `backend/app/udp_network_boundary.py`
- `backend/app/udp_results.py`
- `backend/app/udp_start_preparation.py`
- `backend/app/worker_diagnostics.py`
- `backend/migrations/versions/0034_udp_observation_binding.py`
- `backend/tests/test_udp_discovery.py`
- `backend/tests/test_udp_relay_acceptance.py`
- `docs/nmap-udp-integration.md`
- `src/components/AssessmentTargets.start.test.tsx`
- `src/components/AssessmentTargets.tsx`
- `src/components/ExecutionDetailsDrawer.test.tsx`
- `src/components/ExecutionDetailsDrawer.tsx`
- `src/services/assessmentStart.ts`
- `docs/nmap-udp-validation.md`
