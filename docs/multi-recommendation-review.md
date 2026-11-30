# Scalable recommendation review and Start confirmation

Implements approved Figma frames T-04B (`421:362`), T-04C (`429:257`),
and T-04D (`446:283`). The same selection flow handles one or several tests.

## Behavior

- Group recommendation cards by target identity, service and port. Display each
  proposed test, tool, testing mode and saved decision. Distinct objectives on
  one endpoint remain distinct recommendations.
- One review drawer lists all proposed tests. Select individual tests or
  select/deselect all. Review information and source provenance remain visible.
- Accept saves and reads back each selected review decision, then opens the
  Start confirmation. Reject records the selected decisions without scheduling.
- Start shows the server-owned profile, endpoint and readiness for every accepted
  selection. It requires every remaining test to be ready. Only the explicit
  Start action submits execution requests.
- Submit requests sequentially through existing per-recommendation endpoints.
  This is not an atomic batch: a successful earlier request remains saved if a
  later request fails. Stop at the first failure, show per-test outcomes and
  preserve confirmed requests. Worker scheduling remains unchanged.
- Uncertain requests are reconciled using GET receipts, never another POST.
  Existing requests (including Blocked/Failed/Completed) are read back and are
  never automatically retried. A definitive rejected request needs fresh
  readiness before another explicit Start.
- Freeze the reviewed selection while polling; newly discovered recommendations
  are not silently included. Changed readiness digests require a fresh review.
- Keep bodies scrollable, footers visible, native keyboard checkboxes, focus
  restoration and modal Escape handling. Remove the alternative action and the
  redundant acceptance note approved for removal.

## Security and deployment scope

No backend, policy, migration, systemd, tool activation or database changes.
Existing CSRF/origin/session checks, per-item consent snapshots and authorization,
scope and dispatch verification remain authoritative. No scanner commands were
run for this implementation. Discovery observations are not promoted into
verified vulnerabilities. Testing Completion and severity calculation are outside
this change.

Base: `214227f72fed08c3ef1d2c9782824f6ac47845fc` (ZAP v2 activation implementation).
Branch: `feat/multi-recommendation-review`.
Pending dashboard/report source in the original checkout is not part of this
branch and must be retained when importing into Kali.

## Verification

```sh
npm test
npm run build
npx eslint src/components/RecommendationSelection.tsx \
  src/components/recommendationPresentation.ts \
  src/components/StartSelectedTests.tsx src/components/TestingPage.tsx \
  src/components/RecommendationSelection.test.tsx \
  src/components/StartSelectedTests.test.tsx \
  src/components/TestingPage.selection.test.tsx src/test-fixtures/testing.ts
git diff --check

PYTHONPATH=backend python -m pytest -q -ra \
  backend/tests/test_zap_activation.py \
  backend/tests/test_zap_integration.py \
  backend/tests/test_zap_readiness.py \
  backend/tests/test_recommendation_authorization_review.py \
  backend/tests/test_recommendation_eligibility.py \
  backend/tests/test_dns_recommendation.py
```

In Codex, PostgreSQL integration cases were skipped because no disposable test
DB URL was configured. Use the previously verified, marked disposable database
for those cases on Kali; never use the operational `uptip` database for pytest.
Browser visual acceptance remains required: the local Chromium wrapper has no
installed browser binary, so no screenshot or real-browser acceptance was claimed.

## Safe import with pending local work

Verify the supplied SHA-256 first. From the existing Kali repository:

```sh
bundle="/mnt/hgfs/Kali_Share/ANTIC_UPTIP_Multi_Recommendation_Review.bundle"
git status --short
git bundle verify "$bundle"
git fetch "$bundle" refs/heads/feat/multi-recommendation-review
# Save the printed commit and compare it with the delivered final commit.
git rev-parse FETCH_HEAD
git merge-base --is-ancestor 214227f72fed08c3ef1d2c9782824f6ac47845fc FETCH_HEAD

# A separate checkout keeps ALL existing branches and pending work untouched.
# Use a new path; do not overwrite a previous checkout.
git worktree add -b feat/multi-recommendation-review \
  ../UPTIP-multi-recommendation-review FETCH_HEAD
```

Run frontend tests/build in this new checkout after installing the pinned
lockfile dependencies with `npm ci`. The worktree contains the committed baseline,
not uncommitted dashboard/report/audit changes from the original Kali checkout.
Do not point systemd at this isolated worktree or copy operational environment
files into it. Reconcile those pending changes before using the new UI in the
original development checkout. A normal branch switch or merge will refuse
conflicting local changes; do not force it, reset, clean or drop recovery stashes.
No worker restart or migration is required by this frontend-only change.

## Kali browser acceptance

Using the existing development API, verify:

1. One HTTP recommendation displays a selectable row and singular review title.
2. Nikto and ZAP on the same endpoint share one endpoint group and remain distinct
   objectives. With more recommendations, the same rows and selection work.
3. Deselecting a test excludes it from saved decisions and Start confirmation.
4. Accept only opens confirmation after persisted readback; Cancel makes no
   execution request. Removed notes and alternative controls are absent.
5. Each row shows its own authoritative readiness. A blocked/unavailable test
   disables the shared Start action. No new authorization is inferred from UI.
6. On a properly authorized local assessment, explicitly Start the selection.
   Each tool receives its own queued request/receipt, then dispatches through
   unchanged worker checks. Queueing is not a claim that all tests are Running.
7. If a response is lost, Check scheduling status uses GET only. Already queued
   or historically Blocked executions are not submitted again.
8. Check narrow/mobile viewport scrolling and fixed footer controls, keyboard
   checkbox selection, Escape, focus return, and Testing Completion navigation.
