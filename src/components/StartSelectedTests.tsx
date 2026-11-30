import { useEffect, useRef, useState } from 'react'
import { AssessmentStartError } from '../services/assessmentStart'
import { getRecommendations, getRecommendedStartReadiness, getRecommendedReceipt, startRecommendedTest } from '../services/testing'
import type { Recommendation, RecommendedReadiness } from '../services/testing'
import { RecommendationInformation } from './RecommendationSelection'

type Phase = 'idle' | 'uncertain' | 'confirmed'
type Preview = { state: 'checking' | 'ready' | 'blocked' | 'error'; reason: string; plan?: RecommendedReadiness }
export default function StartSelectedTests({ assessmentId, items, csrfToken, operations, onOperationChange, onClose, onExpired, onStarted, onChanged }: {
  assessmentId: string; items: Recommendation[]; csrfToken: string; operations: Record<string, Phase>;
  onOperationChange: (id: string, phase: Phase) => void; onClose: () => void; onExpired: () => void;
  onStarted: () => void; onChanged: () => void
}) {
  const [selected] = useState(items)
  const [previews, setPreviews] = useState<Record<string, Preview>>({})
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [recordedStatus, setRecordedStatus] = useState<Record<string, string>>({})
  const [retry, setRetry] = useState(0)
  const pending = useRef(false)
  const captured = useRef<Record<string, RecommendedReadiness>>({})
  const phases = useRef(operations)
  const requests = useRef<AbortController | null>(null)
  const callbacks = useRef({ onClose, onExpired, onStarted, onChanged, onOperationChange })
  useEffect(() => { callbacks.current = { onClose, onExpired, onStarted, onChanged, onOperationChange }; phases.current = { ...phases.current, ...operations } })
  const dialog = useRef<HTMLDialogElement>(null), close = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    const trigger = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const node = dialog.current; node?.showModal(); close.current?.focus()
    return () => { requests.current?.abort(); node?.close(); if (trigger?.isConnected) trigger.focus() }
  }, [])
  useEffect(() => {
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout>
    let stopped = false
    captured.current = {}
    async function load() {
      if (pending.current) return
      try {
        const latest = await getRecommendations(assessmentId, controller.signal)
        const next: Record<string, Preview> = {}
        for (const item of selected) {
          if (phases.current[item.id] && phases.current[item.id] !== 'idle') continue
          const current = latest.recommendations.find(r => r.id === item.id)
          if (!current || current.decision !== 'Reviewed' || current.review_outcome !== 'Accepted') {
            next[item.id] = { state: 'blocked', reason: 'Recommendation is no longer accepted. Refresh Recommendations.' }; continue
          }
          const server = await getRecommendedStartReadiness(assessmentId, item.id, controller.signal)
          if (server.reason_code === 'recommended_already_requested') {
            const receipt = await getRecommendedReceipt(assessmentId, item.id, controller.signal)
            if (controller.signal.aborted) return
            phases.current[item.id] = 'confirmed'
            callbacks.current.onOperationChange(item.id, 'confirmed')
            setRecordedStatus(old => ({ ...old, [item.id]: receipt.status }))
            continue
          }
          const previous = captured.current[item.id]
          if (previous && previous.snapshot_digest !== server.snapshot_digest) {
            stopped = true
            next[item.id] = { state: 'blocked', reason: 'The reviewed configuration changed. Refresh readiness and review it again.', plan: previous }
          } else {
            captured.current[item.id] = server
            next[item.id] = { state: server.ready ? 'ready' : 'blocked', reason: server.reason_code, plan: server }
          }
        }
        if (!controller.signal.aborted && !pending.current) setPreviews(next)
      } catch (failure) {
        if (controller.signal.aborted) return
        if (failure instanceof AssessmentStartError && [401, 403, 404].includes(failure.status)) {
          captured.current = {}; stopped = true
          if (failure.status === 401) callbacks.current.onExpired()
        }
        setPreviews(Object.fromEntries(selected.map(r => [r.id, { state: 'error', reason: 'Unable to verify execution readiness.' }])))
      } finally { if (!controller.signal.aborted && !stopped && !pending.current) timer = setTimeout(() => void load(), 5000) }
    }
    void load()
    return () => { controller.abort(); clearTimeout(timer) }
  }, [assessmentId, selected, retry])
  function phase(id: string, value: Phase) {
    phases.current[id] = value; callbacks.current.onOperationChange(id, value)
  }
  const allReady = selected.length > 0 && selected.every(r => operations[r.id] === 'confirmed' || ((!operations[r.id] || operations[r.id] === 'idle') && previews[r.id]?.state === 'ready'))
  const allConfirmed = selected.length > 0 && selected.every(r => operations[r.id] === 'confirmed')
  async function start() {
    if (pending.current || !csrfToken || !allReady || allConfirmed) return
    pending.current = true; setBusy(true); setError('')
    const controller = new AbortController(); requests.current = controller
    let currentId: string | undefined
    try {
      for (const item of selected) {
        if (phases.current[item.id] === 'confirmed') continue
        if (phases.current[item.id] === 'uncertain') throw new Error('Unverified request')
        currentId = item.id
        const digest = captured.current[item.id]?.snapshot_digest
        if (!digest) throw new Error('Missing reviewed digest')
        phase(item.id, 'uncertain')
        const receipt = await startRecommendedTest(assessmentId, item.id, csrfToken, controller.signal, digest)
        if (controller.signal.aborted) return
        setRecordedStatus(old => ({ ...old, [item.id]: receipt.status }))
        phase(item.id, 'confirmed')
      }
      callbacks.current.onStarted(); callbacks.current.onClose()
    } catch (failure) {
      if (controller.signal.aborted) return
      if (failure instanceof AssessmentStartError && failure.status === 401) callbacks.current.onExpired()
      if (currentId && failure instanceof AssessmentStartError && failure.status < 500 && ![408, 429].includes(failure.status)) {
        phase(currentId, 'idle')
        setPreviews(previous => ({ ...previous, [currentId!]: { ...previous[currentId!], state: 'blocked', reason: 'Start rejected. Refresh readiness before another attempt.' } }))
      }
      setError('Scheduling stopped. Confirmed requests are preserved. Check any unverified request before continuing with the remaining tests.')
      callbacks.current.onChanged()
    } finally { pending.current = false; if (!controller.signal.aborted) setBusy(false) }
  }
  async function checkStatus() {
    if (pending.current) return
    pending.current = true; setBusy(true)
    const controller = new AbortController(); requests.current = controller
    try {
      for (const item of selected.filter(r => phases.current[r.id] === 'uncertain')) {
        const receipt = await getRecommendedReceipt(assessmentId, item.id, controller.signal)
        if (controller.signal.aborted) return
        setRecordedStatus(old => ({ ...old, [item.id]: receipt.status }))
        phase(item.id, 'confirmed')
      }
      setError(''); callbacks.current.onChanged()
      if (selected.every(r => phases.current[r.id] === 'confirmed')) { callbacks.current.onStarted(); callbacks.current.onClose() }
      else setRetry(n => n + 1)
    } catch (failure) {
      if (controller.signal.aborted) return
      if (failure instanceof AssessmentStartError && failure.status === 401) callbacks.current.onExpired()
      setError('No authoritative receipt is available yet. Do not submit the unverified request again.')
    } finally { pending.current = false; if (!controller.signal.aborted) setBusy(false) }
  }
  const plural = selected.length !== 1
  const uncertain = selected.some(r => operations[r.id] === 'uncertain')
  return <dialog ref={dialog} className="testing-start-dialog testing-selected-start" aria-labelledby="selected-start-title"
    onCancel={e => { e.preventDefault(); if (!pending.current) onClose() }}>
    <header className="testing-start-header"><div><h2 id="selected-start-title">{plural ? 'Start Selected Tests' : 'Start Test'}</h2>
      <p>Review the accepted tests and their configurations before confirming execution.</p></div>
      <button ref={close} type="button" aria-label="Close Start Test" disabled={busy} onClick={onClose}>×</button></header>
    <div className="testing-start-body"><div className="testing-option-heading"><h3>{selected.length} selected {plural ? 'tests' : 'test'}</h3><span className="testing-start-accepted">Accepted</span></div>
      <section><h4>Execution Details</h4><RecommendationInformation items={selected} /></section>
      <section><h4>Selected Tests</h4><div className="testing-option-list">{selected.map(item => {
        const preview = previews[item.id]
        const status = operations[item.id] === 'confirmed' ? `Request confirmed${recordedStatus[item.id] ? ` · ${recordedStatus[item.id]}` : ''}` : operations[item.id] === 'uncertain' ? 'Scheduling outcome unverified'
          : preview?.state === 'ready' ? 'Ready to Start' : preview?.state === 'blocked' ? `Unavailable — ${preview.reason}`
          : preview?.state === 'error' ? preview.reason : 'Checking readiness…'
        return <article className="testing-test-option" aria-label={item.proposed_test?.name ?? item.title} key={item.id}>
          <h4>{item.proposed_test?.name ?? item.title}</h4><strong className="testing-tool-name">{item.suggested_tool ?? 'Not configured'}</strong>
          <p>{preview?.plan?.endpoint ?? 'Endpoint not available'}</p><p>Profile: {preview?.plan?.configured_profile ?? 'Not configured'}</p>
          <p className="testing-readiness" data-ready={preview?.state === 'ready'} role="status">{status}</p></article>
      })}</div></section>
      <section className="testing-batch-readiness"><h4>Execution Readiness</h4>
        <p>UPTIP revalidates authorization, scope and safety conditions for every selected test.</p>
        {plural && <p>Confirmation queues the selected tests separately. Tests run sequentially under the worker limits; queued does not mean running.</p>}
        {error && <p role="alert">{error}</p>}
        {uncertain && <button type="button" disabled={busy} onClick={() => void checkStatus()}>Check scheduling status</button>}
        {!uncertain && !allConfirmed && !allReady && <button type="button" disabled={busy} onClick={() => { setError(''); setRetry(n => n + 1) }}>Refresh readiness</button>}
      </section>
    </div>
    <footer className="testing-start-footer"><button type="button" disabled={busy} onClick={onClose}>Cancel</button>
      <button type="button" className="analyst-create" disabled={busy || !csrfToken || !allReady || allConfirmed || uncertain} onClick={() => void start()}>
        {busy ? 'Scheduling…' : plural ? `Start Selected Tests (${selected.length})` : 'Start Test'}</button></footer>
  </dialog>
}
