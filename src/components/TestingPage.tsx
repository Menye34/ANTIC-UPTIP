import Details from './ExecutionDetailsDrawer'
import StartRecommendedTest from './StartRecommendedTest'
import TestingCompletion from './TestingCompletion'
import { decideRecommendation } from '../services/testingCompletion'
import type { CompletionOperation } from './TestingCompletion'
import clock from '../assets/testing/Clock.svg'
import { useCallback, useEffect, useRef, useState } from 'react'
import { AssessmentStartError } from '../services/assessmentStart'
import { getTesting, getRecommendations } from '../services/testing'
import type { TestingData, Recommendation, RecommendationData } from '../services/testing'
import plus from '../assets/testing/Plus.svg'
import information from '../assets/testing/Information.svg'
import marker from '../assets/testing/Marker.svg'
import './TestingPage.css'

function timestamp(value: string | null) {
  if (!value) return 'Not recorded'
  const date = new Date(value)
  return Number.isNaN(date.valueOf()) ? 'Not recorded' : date.toLocaleString()
}

function StatusMessage({ data }: { data: TestingData }) {
  const c = data.counts
  return <p>{c.queued > 0 && `${c.queued} ${c.queued === 1 ? 'test is' : 'tests are'} queued; queued tests are not running. `}
    {c.in_progress > 0 && `${c.in_progress} ${c.in_progress === 1 ? 'test is' : 'tests are'} in progress. `}
    {c.completed > 0 && `${c.completed} completed. `}{c.failed > 0 && `${c.failed} failed. `}
    {c.blocked > 0 && `${c.blocked} blocked. `}{c.stopped > 0 && `${c.stopped} stopped. `}
    {c.cancelled > 0 && `${c.cancelled} cancelled. `}Select View Details to review the latest available execution information.</p>
}


const eventNames: Record<string, string> = {
  execution_queued: 'Queued', execution_claimed: 'Execution claimed',
  scanner_started: 'Scanner started', evidence_persisted: 'Evidence saved',
  execution_finished: 'Execution finished', dispatch_blocked: 'Dispatch blocked',
  recovery_required: 'Recovery required',
}
function eventLabel(event: string) {
  return eventNames[event] ?? event.replace(/_/g, ' ')
}

function SuggestionFields({ recommendation }: { recommendation: Recommendation }) {
  return <dl className="testing-review-fields testing-three-fields">
    <div><dt>Target</dt><dd>{recommendation.target}</dd></div>
    <div><dt>Service</dt><dd>{recommendation.service ?? 'Not identified'}</dd></div>
    <div><dt>Port</dt><dd>{recommendation.port ?? 'Not identified'}</dd></div>
  </dl>
}

function RecommendationReview({ assessmentId, recommendation, onClose, onExpired, csrfToken, onChanged }: {
  assessmentId: string; recommendation: Recommendation; onClose: () => void; onExpired: () => void; csrfToken: string; onChanged: () => void
}) {
  const [saving, setSaving] = useState(false)
  const [decisionError, setDecisionError] = useState('')
  const [uncertain, setUncertain] = useState(false)
  const pending = useRef(false)
  const decisionController = useRef<AbortController | null>(null)
  useEffect(() => () => decisionController.current?.abort(), [])
  async function decide(outcome: 'Accepted' | 'Rejected') {
    if (pending.current || uncertain || !csrfToken) return
    pending.current = true; setSaving(true); setDecisionError('')
    const controller = new AbortController(); decisionController.current = controller
    try {
      await decideRecommendation(assessmentId, recommendation.id, 'Reviewed', csrfToken, controller.signal, outcome)
      const verified = await getRecommendations(assessmentId, controller.signal)
      const current = verified.recommendations.find(item => item.id === recommendation.id)
      if (!current || current.decision !== 'Reviewed' || current.review_outcome !== outcome) throw new Error('Review not verified')
      if (!controller.signal.aborted) { onChanged(); onClose() }
    } catch (failure) {
      if (controller.signal.aborted) return
      if (failure instanceof AssessmentStartError && failure.status === 401) onExpired()
      const unknown = !(failure instanceof AssessmentStartError) || failure.status >= 500 || [408,429].includes(failure.status)
      setUncertain(unknown)
      setDecisionError(unknown ? 'Review outcome is unverified. Close and refresh recommendations before another decision.' : 'The decision was not saved. Refresh the current assessment before retrying.')
      onChanged()
    } finally { if (!controller.signal.aborted) { pending.current=false;setSaving(false) } }
  }

  const dialog = useRef<HTMLDialogElement>(null)
  const closeButton = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    const trigger = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const element = dialog.current
    element?.showModal()
    closeButton.current?.focus()
    return () => { element?.close(); if (trigger?.isConnected) trigger.focus() }
  }, [])
  return <dialog ref={dialog} className="testing-review-dialog" aria-labelledby="recommendation-review-title"
    onCancel={event => { event.preventDefault(); if (!saving) onClose() }}>
    <header className="testing-review-header"><h2 id="recommendation-review-title">Review Recommendation</h2>
      <button ref={closeButton} type="button" aria-label="Close recommendation review" disabled={saving} onClick={onClose}>×</button></header>
    <div className="testing-review-body">
        <section aria-label="Selected Suggestion"><h3>{recommendation.title}</h3><span className="testing-recommendation-status">{recommendation.decision === null && <img src={clock} alt="" />}{recommendation.decision === 'Reviewed' ? recommendation.review_outcome ?? 'Reviewed' : recommendation.decision ?? 'Pending Review'}</span></section>
        <section aria-label="Recommendation Information"><h3>Recommendation Information</h3><SuggestionFields recommendation={recommendation} /></section>
        <section><h3>Why is this recommended?</h3>{(recommendation.explanation ?? [recommendation.reason]).map((text, index) => <p key={index}>{text}</p>)}</section>
        <section aria-label="Source Test"><h3>Source Test</h3><dl className="testing-review-fields testing-three-fields">
          <div><dt>Test</dt><dd>{recommendation.source_test?.test_name ?? 'Not available'}</dd></div>
          <div><dt>Tool</dt><dd>{recommendation.source_test?.tool ?? 'Not available'}</dd></div>
          <div><dt>Status</dt><dd>{recommendation.source_test
            ? <span className="testing-state testing-status-badge" data-status={recommendation.source_test.status}>{recommendation.source_test.status}</span> : 'Not available'}</dd></div>
        </dl></section>
        <section aria-label="Proposed Test"><h3>Proposed Test</h3>{recommendation.proposed_test ? <>
          <dl className="testing-review-fields testing-proposed-fields"><div><dt>Test</dt><dd>{recommendation.proposed_test.name}</dd></div><div><dt>Proposed Tool</dt><dd>{recommendation.proposed_test.tool}</dd></div></dl><h4>Test Description</h4>
          <p>{recommendation.proposed_test.id === 'http-server-assessment'
            ? 'Examines the web server for security misconfigurations, outdated software, and potentially exposed files and resources.'
            : recommendation.proposed_test.description}</p>
          {recommendation.tool_integration_status !== 'integrated' &&
            <p role="status">This test is not yet available to run.</p>}
        </> : <p>No executable follow-up test is currently supported for this observation.</p>}</section>
    </div>
    {decisionError && <p role="alert">{decisionError}</p>}
    <footer className="testing-review-footer">
      {recommendation.kind === 'evidence_followup' ? <>
        <button type="button" className={recommendation.review_outcome === 'Accepted' ? 'testing-review-accept' : undefined}
          aria-pressed={recommendation.review_outcome === 'Accepted'}
          disabled={!csrfToken || saving || uncertain} onClick={() => void decide('Accepted')}>Accept</button>
        <button type="button"
          className={recommendation.review_outcome === 'Rejected' ? 'testing-review-accept' : undefined}
          aria-pressed={recommendation.review_outcome === 'Rejected'}
          disabled={!csrfToken || saving || uncertain}
          onClick={() => void decide('Rejected')}>Reject</button>
      </> : <button type="button" disabled>Start Test</button>}
    </footer>
  </dialog>
}

function observationLabel(item: { type: string; data: Record<string, unknown> }) {
  const d = item.data
  if (item.type === 'service_discovery' && typeof d.address === 'string'
      && Number.isInteger(d.port) && d.state === 'open' && d.transport === 'tcp'
      && typeof d.service === 'string' && d.service.length > 0) {
    return `${d.address}:${d.port} · TCP open · ${d.service.toUpperCase()}${typeof d.version === 'string' ? ` · ${d.version}` : ''}`
  }
  return item.type === 'host_discovery' && typeof d.address === 'string' && typeof d.status === 'string'
    ? `${d.address}: ${d.status}` : item.type
}

type TestingPageProps = { assessmentId: string; onExpired: () => void; csrfToken?: string; onContinueToFindings?: () => void }

export default function TestingPage(props: TestingPageProps) {
  return <TestingAssessment key={props.assessmentId} {...props} />
}

function TestingAssessment({ assessmentId, onExpired: notifyExpired, csrfToken = '', onContinueToFindings }: TestingPageProps) {
  const expirationReported = useRef(false)

  const onExpired = useCallback(() => {
    if (expirationReported.current) return
    expirationReported.current = true
    notifyExpired()
  }, [notifyExpired])

  const [data, setData] = useState<TestingData>()
  const [error, setError] = useState('')
  const [retry, setRetry] = useState(0)
  const [selected, setSelected] = useState<string>()
  const [activeTab, setActiveTab] = useState<'activity' | 'recommendations' | 'completion'>('activity')
  const detailButton = useRef<HTMLButtonElement | null>(null)
  const [recommendations, setRecommendations] = useState<RecommendationData>()
  const [recommendationError, setRecommendationError] = useState('')
  const [recommendationRetry, setRecommendationRetry] = useState(0)
  const [reviewedRecommendation, setReviewedRecommendation] = useState<string>()
  const [startRecommendation, setStartRecommendation] = useState<string>()
  const [recommendedOperations, setRecommendedOperations] = useState<Record<string, 'idle' | 'uncertain' | 'confirmed'>>({})
  const recommendationGeneration = useRef(0)
  const [completionOperation, setCompletionOperation] = useState<CompletionOperation>({ phase: 'idle' })

  useEffect(() => {
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout> | undefined
    let forbidden = false
    async function load() {
      try {
        const result = await getTesting(assessmentId, controller.signal)
        if (controller.signal.aborted) return
        setData(result)
        setError('')
      } catch (failure) {
        if (controller.signal.aborted) return
        if (failure instanceof AssessmentStartError && [401, 403, 404].includes(failure.status)) {
          forbidden = true
          setData(undefined)
          setSelected(undefined)
          recommendationGeneration.current += 1
          setRecommendations(undefined)
          setReviewedRecommendation(undefined)
          setStartRecommendation(undefined)
          setError(failure.status === 401 ? 'Your session has ended. Sign in again to continue.' : 'Assessment unavailable.')
          if (failure.status === 401) onExpired()
        } else setError('Unable to refresh Testing. Retry to retrieve the latest status.')
      } finally {
        if (!controller.signal.aborted && !forbidden) timer = setTimeout(() => { void load() }, 5000)
      }
    }
    void load()
    return () => { controller.abort(); clearTimeout(timer) }
  }, [assessmentId, onExpired, retry])

  const hasTestingData = data !== undefined
  const invalidateRecommendations = useCallback(() => {
    recommendationGeneration.current += 1
    setRecommendationError('')
    setRecommendationRetry(n => n + 1)
  }, [])

  useEffect(() => {
    if (!hasTestingData || error) return
    const generation = ++recommendationGeneration.current
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout> | undefined
    let stopped = false
    async function load() {
      try {
        const result = await getRecommendations(assessmentId, controller.signal)
        if (controller.signal.aborted || generation !== recommendationGeneration.current) return
        setRecommendations(result)
        setRecommendationError('')
      } catch (failure) {
        if (controller.signal.aborted || generation !== recommendationGeneration.current) return
        if (failure instanceof AssessmentStartError && [401, 403, 404].includes(failure.status)) {
          stopped = true
          setRecommendations(undefined)
          setRecommendationError(failure.status === 401 ? 'Your session has ended. Sign in again to continue.' : 'Recommendations unavailable.')
          if (failure.status === 401) onExpired()
        } else setRecommendationError('Unable to load recommendations. Retry to retrieve the latest suggestions.')
      } finally {
        if (!controller.signal.aborted && generation === recommendationGeneration.current && !stopped) timer = setTimeout(() => { void load() }, 5000)
      }
    }
    void load()
    return () => { controller.abort(); clearTimeout(timer) }
  }, [activeTab, assessmentId, hasTestingData, error, onExpired, recommendationRetry])

  const empty = data?.counts.total === 0
  const scope = data?.authorization_scope
  return <>
    <nav aria-label="Breadcrumb">Testing</nav>
    <header className="testing-heading"><div><h1>Testing</h1>
      <p>Run security tests, check recommendations, and review your testing progress.</p></div>
      <button type="button" className="analyst-create testing-manual" disabled title="Manual testing is unavailable in this release">
        <img src={plus} alt="" />Run Manual Test</button>
    </header>
    <div className="testing-tabs" role="tablist" aria-label="Testing views">
      <button type="button" role="tab" id="test-activity-tab" aria-selected={activeTab === 'activity'} aria-controls="test-activity-panel" onClick={() => setActiveTab('activity')}>Test Activity</button>
      <button type="button" role="tab" id="recommendations-tab" aria-selected={activeTab === 'recommendations'} aria-controls="recommendations-panel" onClick={() => setActiveTab('recommendations')}>Recommendations <span className="testing-recommendation-count" aria-label={recommendations ? `${recommendations.count} recommendations` : 'Recommendation count unavailable'}>{recommendations?.count ?? '—'}</span></button>
      <button type="button" role="tab" id="testing-completion-tab" aria-selected={activeTab === 'completion'} aria-controls="testing-completion-panel" onClick={() => setActiveTab('completion')}>Testing Completion</button>
    </div>
    {error && <section className="testing-load-error analyst-card" role="alert"><p>{error}</p>
      {data && <p>Displaying the last retrieved data; current status is unverified.</p>}
      <button className="analyst-link" type="button" onClick={() => setRetry(n => n + 1)}>Retry</button></section>}
    {!data && !error && <p role="status">Loading Testing…</p>}
    {data && <div role="tabpanel" id={activeTab === 'activity' ? 'test-activity-panel' : activeTab === 'recommendations' ? 'recommendations-panel' : 'testing-completion-panel'} aria-labelledby={activeTab === 'activity' ? 'test-activity-tab' : activeTab === 'recommendations' ? 'recommendations-tab' : 'testing-completion-tab'} className="testing-panel">
      {activeTab === 'completion' ? <TestingCompletion assessmentId={assessmentId} csrfToken={csrfToken} operation={completionOperation} onOperationChange={setCompletionOperation} onExpired={onExpired} onDecisionsChanged={invalidateRecommendations} onContinue={() => setActiveTab('activity')} onContinueToFindings={onContinueToFindings} onRecommendations={() => setActiveTab('recommendations')} /> : activeTab === 'recommendations' ? <>
        <div className="testing-metrics">{[
          ['Total Tests', data.counts.total], ['In Progress', data.counts.in_progress],
          ['Completed', data.counts.completed], ['Failed', data.counts.failed],
        ].map(([label, value]) => <section className="analyst-card" key={label} aria-label={String(label)}>
          <p>{label}</p><strong>{value}</strong></section>)}</div>
        <section className="testing-notice" aria-label="Current Status"><img src={information} alt="" />
          <div><h2>Current Status</h2>{data.counts.total === 0
            ? <p>No tests have been scheduled. Recommendations will appear when supported results become available.</p>
            : <><p>Recommendations are based on the information currently available.</p><StatusMessage data={data} /></>}</div></section>
        <section className="analyst-card testing-recommendations" aria-label="Recommendations">
          <h2>Recommendations</h2>
          <p>Review recommended testing actions before deciding whether to proceed.</p>
          {recommendationError && <div role="alert"><p>{recommendationError}</p>
            {recommendations && <p>Displayed suggestions are from the last successful read; current decisions are unverified.</p>}
            <button type="button" className="analyst-link" onClick={() => setRecommendationRetry(n => n + 1)}>Retry recommendations</button></div>}
          {!recommendations && !recommendationError && <p role="status">Loading recommendations…</p>}
          {recommendations?.count === 0 && !recommendationError && <div className="testing-recommendations-empty">
            <div className="testing-recommendations-empty-icon" aria-hidden="true">⌕</div>
            <h3>No suggested next steps yet</h3>
            <p>{recommendations.no_recommendation_reason === 'no_supported_followup'
              ? 'Services were discovered, but no supported follow-up recommendation matches the available evidence.'
              : 'No recommendations are available for this assessment yet. Suggested next steps will appear here when supported analysis is available. Host discovery alone does not identify services or web applications.'}</p>
          </div>}
          {recommendations && recommendations.count > 0 && <div className="testing-recommendation-list">
            {recommendations.recommendations.map(item => <article className="testing-recommendation-item" key={item.id}>
              <div className="testing-recommendation-title"><h3>{item.title}</h3><span className="testing-recommendation-status">{item.decision === null && <img src={clock} alt="" />}{item.decision === 'Reviewed' ? item.review_outcome ?? 'Reviewed' : item.decision ?? 'Pending Review'}</span></div>
              <SuggestionFields recommendation={item} />
              <p className="testing-recommendation-reason">{item.reason}</p>

              {item.kind === 'evidence_followup' && item.decision === 'Reviewed' && item.review_outcome === 'Accepted' ?
                <button type="button" className="analyst-create testing-review-action" disabled={!!recommendationError} onClick={event => { event.currentTarget.focus(); setStartRecommendation(item.id) }}>Start Test</button> :
                <button type="button" className="analyst-create testing-review-action" onClick={event => { event.currentTarget.focus(); setReviewedRecommendation(item.id) }}>Review Recommendation</button>}
            </article>)}
          </div>}
        </section>
      </> : <>
      <div className="testing-metrics">{[
        ['Total Tests', data.counts.total], ['In Progress', data.counts.in_progress],
        ['Completed', data.counts.completed], ['Failed', data.counts.failed],
      ].map(([label, value]) => <section className="analyst-card" key={label} aria-label={String(label)}>
        <p>{label}</p><strong>{value}</strong></section>)}</div>
      {!empty && <section className="testing-notice" aria-label="Current Status"><img src={information} alt="" />
        <div><h2>Current Status</h2><StatusMessage data={data} /></div></section>}
      <section className={'analyst-card testing-activity' + (empty ? ' testing-activity-empty' : '')}>
        <h2>Test Activity</h2><p>{empty ? 'Tests started for this assessment will appear here.' : 'Monitor your tests and review their results.'}</p>
        {empty ? <div className="testing-empty"><div aria-hidden="true">◇</div><h3>No tests have been run yet</h3>
          <p>No baseline executions have been scheduled for this assessment. Test activity and results will appear here.</p>
          <small>Manual testing is not available in this release.</small></div>
          : <><div className="testing-table-scroll"><table aria-label="Test Activity"><thead><tr>
            {['Test', 'Tool', 'Target', 'Status', 'Actions'].map(label => <th scope="col" key={label}>{label}</th>)}
          </tr></thead><tbody>{data.executions.map(execution => <tr key={execution.id}>
            <th scope="row">{execution.test_name}</th><td>{execution.tool}</td><td>{execution.target}</td>
            <td><span className="testing-state" data-status={execution.status}>{execution.status}</span></td>
            <td><button type="button" className="analyst-link" aria-label={'View Details: ' + execution.test_name + ' on ' + execution.target}
              onClick={event => { detailButton.current = event.currentTarget; setSelected(execution.id) }}>View Details</button></td>
          </tr>)}</tbody></table></div><small>Additional tests will appear here as they are scheduled.</small></>}
      </section>
      {!empty && <>
        <section className="testing-notice"><img src={information} alt="" /><div><h2>View Test Results</h2>
          <p>Select View Details to review recorded execution attempts, processing outcomes and evidence summaries.</p></div></section>
        <div className="testing-context">
          <section className="analyst-card"><h2>Authorization &amp; Scope</h2><p>What this assessment is allowed to test.</p>
            <dl className="testing-metadata">
              <div><dt>Authorized scope</dt><dd>{scope?.boundaries?.length ? scope.boundaries.map(b => b.value).join(', ') : 'Reviewed scope unavailable'}</dd></div>
              <div><dt>Targets under test</dt><dd>{[...new Set(data.executions.map(row => row.target))].join(', ')}</dd></div>
              <div><dt>Baseline</dt><dd>{[...new Set(data.executions.map(row => `${row.test_name} v${row.profile_version}`))].join(', ')}</dd></div>
              <div><dt>Automation policy</dt><dd>{scope?.policy?.id ? `${scope.policy.id} v${scope.policy.version ?? '—'}` : 'Not provided'}</dd></div>
              <div><dt>Authorization mode</dt><dd>{scope?.mode ?? 'Not recorded'}</dd></div>
              <div><dt>Excluded targets</dt><dd>{scope?.excluded_targets.length ?? 0}</dd></div>
              <div><dt>Excluded activities</dt><dd>{scope?.excluded_activities.length ?? 0}</dd></div>
              <div><dt>Authorized by</dt><dd>{scope?.authorized_by ? `${scope.authorized_by.username} · ${timestamp(scope.authorized_by.confirmed_at)}` : 'Not recorded'}</dd></div>
            </dl></section>
          <section className="analyst-card"><h2>Discovered So Far</h2><p>Discovery and security-test results.</p>
            <div className="testing-discoveries">{([['Open ports', data.discovery_totals?.open_ports], ['Services', data.discovery_totals?.services], ['Web target', data.discovery_totals?.web_targets]] as const).map(([label, count]) => <div key={label}><strong>{count ?? '—'}</strong><small>{label}</small></div>)}</div>
            <p>Recorded discovery observations are listed below. A detected service does not establish a web application or vulnerability.</p>
            <p>{data.discovered_so_far.filter(item => item.type === 'host_discovery' && item.data?.status === 'up').length} responding host observations · {data.discovered_so_far.filter(item => item.partial).length} partial observations</p>
            {data.discovered_so_far.length ? <ul>{data.discovered_so_far.map(item => <li key={item.id}>
              {observationLabel(item)}{item.partial && ' (partial)'}</li>)}</ul> : <p>No discovery observations recorded.</p>}
          </section>
          <section className="analyst-card"><h2>Recent Activity</h2><p>Latest testing events.</p>
            {data.recent_activity.length ? <ul className="testing-events">{data.recent_activity.map((item, index) => {
              const execution = data.executions.find(row => row.id === item.execution_id)
              return <li key={item.execution_id + ':' + index}><img src={marker} alt="" /><div>
                <span>{`${execution?.test_name ?? 'Execution'}: ${eventLabel(item.event)}`}</span>
                <small><time dateTime={item.occurred_at}>{timestamp(item.occurred_at)}</time></small></div></li>
            })}</ul> : <p>No testing events recorded.</p>}
            <button type="button" className="analyst-link" disabled title="Audit Log is unavailable in this release">View Audit Log</button>
          </section>
        </div>
      </>}
      </>}
    </div>}
    {reviewedRecommendation && recommendations?.recommendations.some(item => item.id === reviewedRecommendation) && <RecommendationReview assessmentId={assessmentId} onExpired={onExpired} csrfToken={csrfToken} onChanged={invalidateRecommendations}
      recommendation={recommendations.recommendations.find(item => item.id === reviewedRecommendation)!}
      onClose={() => setReviewedRecommendation(undefined)} />}
    {startRecommendation && !recommendationError && recommendations?.recommendations.some(item => item.id === startRecommendation && item.decision === 'Reviewed' && item.review_outcome === 'Accepted') &&
      <StartRecommendedTest operation={recommendedOperations[startRecommendation] ?? 'idle'} onOperationChange={phase => setRecommendedOperations(previous => ({ ...previous, [startRecommendation]: phase }))} assessmentId={assessmentId} csrfToken={csrfToken} onExpired={onExpired} onStarted={() => { setRetry(n => n + 1); invalidateRecommendations(); setActiveTab('activity') }} recommendation={recommendations.recommendations.find(item => item.id === startRecommendation)!}
        onClose={() => setStartRecommendation(undefined)} />}
    {selected && <Details key={assessmentId + ':' + selected} assessmentId={assessmentId} executionId={selected} onExpired={onExpired}
      onClose={() => { setSelected(undefined); detailButton.current?.focus() }} />}
  </>
}
