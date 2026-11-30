import { useEffect, useRef, useState } from 'react'
import { decideRecommendation } from '../services/testingCompletion'
import { getRecommendations } from '../services/testing'
import { AssessmentStartError } from '../services/assessmentStart'
import type { Recommendation } from '../services/testing'
import { recommendationStatus, testMode } from './recommendationPresentation'

export function RecommendationInformation({ items }: { items: Recommendation[] }) {
  const values = (read: (r: Recommendation) => string) => [...new Set(items.map(read))].join(', ')
  return <dl className="testing-review-fields testing-three-fields">
    <div><dt>Target</dt><dd>{values(r => r.target)}</dd></div>
    <div><dt>Service</dt><dd>{values(r => r.service ?? 'Not identified')}</dd></div>
    <div><dt>TCP ports</dt><dd>{values(r => r.port === null ? 'Not identified' : String(r.port))}</dd></div>
  </dl>
}
export function RecommendationOption({ item, children }: { item: Recommendation; children?: React.ReactNode }) {
  return <article className="testing-test-option">
    <div className="testing-option-heading"><h4>{item.proposed_test?.name ?? item.title}</h4><span className="testing-mode">{testMode(item)}</span></div>
    <strong className="testing-tool-name">{item.proposed_test?.tool ?? item.suggested_tool ?? 'Not configured'}</strong>
    <p>{item.service ?? 'Service not identified'} · {item.target}{item.port !== null ? `:${item.port}` : ''}</p>
    <p>{item.proposed_test?.description ?? item.reason}</p>
    {children}
  </article>
}

export default function RecommendationSelection({ assessmentId, items, csrfToken, onClose, onExpired, onChanged, onAccepted }: {
  assessmentId: string; items: Recommendation[]; csrfToken: string; onClose: () => void; onExpired: () => void;
  onChanged: () => void; onAccepted: (ids: string[]) => void
}) {
  // Freeze the reviewed list: polling must not silently add another test to a selection.
  const [reviewed] = useState(items)
  const eligible = reviewed.filter(r => r.kind === 'evidence_followup' && !!r.proposed_test)
  const [selected, setSelected] = useState(() => eligible.map(r => r.id))
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [locked, setLocked] = useState(false)
  const pending = useRef(false)
  const controller = useRef<AbortController | null>(null)
  const dialog = useRef<HTMLDialogElement>(null)
  const close = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    const trigger = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const node = dialog.current; node?.showModal(); close.current?.focus()
    return () => { controller.current?.abort(); node?.close(); if (trigger?.isConnected) trigger.focus() }
  }, [])
  async function decide(outcome: 'Accepted' | 'Rejected') {
    if (pending.current || locked || !csrfToken || !selected.length) return
    pending.current = true; setSaving(true); setError('')
    const abort = new AbortController(); controller.current = abort
    let verifiedCount = 0
    try {
      for (const id of selected) {
        await decideRecommendation(assessmentId, id, 'Reviewed', csrfToken, abort.signal, outcome)
        const latest = await getRecommendations(assessmentId, abort.signal)
        const current = latest.recommendations.find(r => r.id === id)
        if (current?.decision !== 'Reviewed' || current.review_outcome !== outcome) throw new Error('Unverified review')
        if (abort.signal.aborted) return
        verifiedCount++
      }
      onChanged()
      if (outcome === 'Accepted') onAccepted(selected)
      else onClose()
    } catch (failure) {
      if (abort.signal.aborted) return
      setLocked(true)
      if (failure instanceof AssessmentStartError && failure.status === 401) onExpired()
      setError(`${verifiedCount} of ${selected.length} decisions verified. Remaining outcomes are unverified; review stopped. Close and refresh recommendations to check saved decisions before continuing.`)
      onChanged()
    } finally { pending.current = false; if (!abort.signal.aborted) setSaving(false) }
  }
  const plural = reviewed.length !== 1
  const sourceKeys = new Set(reviewed.map(r => JSON.stringify([r.source_evidence_id, r.source_test])))
  return <dialog ref={dialog} className="testing-review-dialog testing-selection-dialog" aria-labelledby="recommendation-selection-title"
    onCancel={e => { e.preventDefault(); if (!pending.current) onClose() }}>
    <header className="testing-review-header"><h2 id="recommendation-selection-title">Review Recommendation{plural ? 's' : ''}</h2>
      <button ref={close} type="button" aria-label="Close recommendation review" disabled={saving} onClick={onClose}>×</button></header>
    <div className="testing-review-body">
      <section className="testing-selection-heading"><h3>{reviewed.length} proposed {plural ? 'tests' : 'test'}</h3></section>
      <section><h3>Recommendation Information</h3><RecommendationInformation items={reviewed} /></section>
      <section><h3>Why {plural ? 'are these tests' : 'is this'} recommended?</h3>
        {[...new Set(reviewed.flatMap(r => r.explanation ?? [r.reason]))].map(text => <p key={text}>{text}</p>)}</section>
      <section aria-label="Source Test"><h3>Source Test{sourceKeys.size > 1 ? 's' : ''}</h3>
        {reviewed.filter((r, i, all) => all.findIndex(other => other.source_evidence_id === r.source_evidence_id) === i).map(r => <dl key={r.id} className="testing-review-fields testing-three-fields">
          <div><dt>Test</dt><dd>{r.source_test?.test_name ?? 'Not available'}</dd></div>
          <div><dt>Tool</dt><dd>{r.source_test?.tool ?? 'Not available'}</dd></div>
          <div><dt>Status</dt><dd>{r.source_test?.status ?? 'Not available'}</dd></div></dl>)}
      </section>
      <section aria-label="Proposed Tests"><div className="testing-option-heading"><h3>Proposed Tests</h3>
        <button type="button" className="analyst-link" disabled={saving || locked || !eligible.length}
          onClick={() => setSelected(selected.length === eligible.length ? [] : eligible.map(r => r.id))}>{selected.length === eligible.length ? 'Deselect all' : 'Select all'}</button></div>
        <div className="testing-option-list">{reviewed.map(item => <div className="testing-selectable-option" key={item.id}>
          <label className="testing-option-checkbox"><input type="checkbox" aria-label={`Select ${item.proposed_test?.name ?? item.title}`}
            checked={selected.includes(item.id)} disabled={saving || locked || !eligible.some(r => r.id === item.id)}
            onChange={e => setSelected(ids => e.target.checked ? [...ids, item.id] : ids.filter(id => id !== item.id))} /></label>
          <RecommendationOption item={item}><span className="testing-recommendation-status">{recommendationStatus(item)}</span>
            {item.tool_integration_status !== 'integrated' && <p>This test is not yet available to run.</p>}</RecommendationOption>
        </div>)}</div>
      </section>
      {error && <p role="alert">{error}</p>}
    </div>
    <footer className="testing-review-footer testing-selection-footer"><p>{selected.length} of {eligible.length} selected</p>
      <button type="button" disabled={saving} onClick={onClose}>Cancel</button>
      <button type="button" disabled={saving || locked || !csrfToken || !selected.length} onClick={() => void decide('Rejected')}>Reject{plural ? ' Selected' : ''}</button>
      <button type="button" className="testing-review-accept" disabled={saving || locked || !csrfToken || !selected.length}
        onClick={() => void decide('Accepted')}>{saving ? 'Saving…' : plural ? `Accept Selected (${selected.length})` : 'Accept'}</button>
    </footer>
  </dialog>
}
