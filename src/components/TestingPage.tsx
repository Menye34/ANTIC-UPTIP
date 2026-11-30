import Details from './ExecutionDetailsDrawer'
import StartSelectedTests from './StartSelectedTests'
import RecommendationSelection from './RecommendationSelection'
import { groupRecommendations, recommendationStatus, testMode } from './recommendationPresentation'
import TestingCompletion from './TestingCompletion'
import type { CompletionOperation } from './TestingCompletion'
import { useCallback, useEffect, useRef, useState } from 'react'
import { AssessmentStartError } from '../services/assessmentStart'
import { getTesting, getRecommendations } from '../services/testing'
import type { TestingData, RecommendationData } from '../services/testing'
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
  const [reviewedRecommendation, setReviewedRecommendation] = useState<string[]>()
  const [startRecommendation, setStartRecommendation] = useState<string[]>()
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
          {recommendations && recommendations.count > 0 && <>
            <div className="testing-recommendation-actions">
              <button type="button" className="analyst-create" disabled={!!recommendationError}
                onClick={event => { event.currentTarget.focus(); setReviewedRecommendation(recommendations.recommendations.map(r => r.id)) }}>
                {recommendations.count === 1 ? 'Review Recommendation' : `Review Recommendations (${recommendations.count})`}</button>
              {recommendations.recommendations.some(r => r.kind === 'evidence_followup' && r.decision === 'Reviewed' && r.review_outcome === 'Accepted') &&
                <button type="button" className="analyst-create" disabled={!!recommendationError} onClick={event => {
                  event.currentTarget.focus(); setStartRecommendation(recommendations.recommendations.filter(r => r.kind === 'evidence_followup' && r.decision === 'Reviewed' && r.review_outcome === 'Accepted').map(r => r.id))
                }}>Start Accepted Tests</button>}
            </div>
            <div className="testing-recommendation-list">{groupRecommendations(recommendations.recommendations).map(group =>
              <section className="testing-endpoint-group" key={JSON.stringify([group[0].target_id, group[0].service, group[0].port])}>
                <div className="testing-option-heading"><h3><span>{group[0].target}</span> · {group[0].service ?? 'Service not identified'}{group[0].port !== null ? ` · TCP ${group[0].port}` : ''}</h3>
                  <span className="testing-mode">{group.length} {group.length === 1 ? 'recommendation' : 'recommendations'}</span></div>
                {group.map(item => <article className="testing-recommendation-item" key={item.id}>
                  <div className="testing-recommendation-title"><h3>{item.title}</h3><span className="testing-mode">{testMode(item)}</span></div>
                  <strong className="testing-tool-name">{item.suggested_tool ?? 'Not configured'}</strong>
                  <p className="testing-recommendation-reason">{item.reason}</p>
                  <span className="testing-recommendation-status">{recommendationStatus(item)}</span>
                </article>)}
              </section>)}
            </div>
          </>}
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
    {reviewedRecommendation && recommendations && <RecommendationSelection key={reviewedRecommendation.join(':')}
      assessmentId={assessmentId} csrfToken={csrfToken} onExpired={onExpired} onChanged={invalidateRecommendations}
      items={recommendations.recommendations.filter(item => reviewedRecommendation.includes(item.id))}
      onAccepted={ids => { setReviewedRecommendation(undefined); setStartRecommendation(ids) }}
      onClose={() => setReviewedRecommendation(undefined)} />}
    {startRecommendation && !recommendationError && recommendations && <StartSelectedTests key={startRecommendation.join(':')}
      operations={recommendedOperations} onOperationChange={(id, phase) => setRecommendedOperations(previous => ({ ...previous, [id]: phase }))}
      assessmentId={assessmentId} csrfToken={csrfToken} onExpired={onExpired}
      items={recommendations.recommendations.filter(item => startRecommendation.includes(item.id))}
      onChanged={() => { setRetry(n => n + 1); invalidateRecommendations() }}
      onStarted={() => { setRetry(n => n + 1); invalidateRecommendations(); setActiveTab('activity') }}
      onClose={() => setStartRecommendation(undefined)} />}
    {selected && <Details key={assessmentId + ':' + selected} assessmentId={assessmentId} executionId={selected} onExpired={onExpired}
      onClose={() => { setSelected(undefined); detailButton.current?.focus() }} />}
  </>
}
