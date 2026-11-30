import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import FindingsPage from './FindingsPage'

const aid = 'assessment-one'
const finding = {
  id: 'finding-one', title: 'Missing CSP', severity: 'Medium', affected_target: 'http://192.0.2.1:8000/',
  source: 'Nikto, OWASP ZAP', sources: ['Nikto', 'OWASP ZAP'], review_status: 'Not Required', revision: 0,
  source_test: 'HTTP assessment', description: 'Missing policy', impact: 'Potential content injection',
  remediation: 'Configure CSP', security_control: 'CSP', observed_condition: 'Header absent', detected_issue: 'Missing CSP',
  analyst_notes: '', severity_reason: 'Scanner-reported severity retained.',
  classifications: [{ source: 'Nikto', reported_severity: null, confidence: null, observation_id: 'one' },
    { source: 'OWASP ZAP', reported_severity: 'Medium', confidence: 3, observation_id: 'two' }],
  evidence: ['Nikto', 'OWASP ZAP'].map((source, i) => ({ source, source_test: 'HTTP assessment',
    observation_id: String(i), evidence_id: 'job-' + i, detected_issue: 'Missing CSP', content: source + ' recorded absence',
    workflow: 'recommended', original_output_url: `/api/v1/assessments/${aid}/testing/executions/job-${i}/evidence/job-${i}` })),
}
const response = (value: unknown, status = 200) => ({ ok: status < 400, status, json: async () => value })
let saved = { ...finding }
let fail = false
let writes = 0
beforeEach(() => {
  saved = { ...finding }; fail = false; writes = 0
  vi.stubGlobal('fetch', vi.fn(async (url: string, options?: RequestInit) => {
    if (options?.method === 'PATCH') {
      writes++
      if (fail) throw new Error('Network interrupted')
      saved = { ...saved, ...JSON.parse(String(options.body)), revision: 1, review_status: 'Reviewed' }
      return response(saved)
    }
    if (url.endsWith('/findings/' + finding.id)) return response(saved)
    return response({ id: aid, name: 'Assessment', reference: 'A-1', status: 'Finding Review', created_by: 'analyst' })
  }))
  Object.defineProperty(HTMLDialogElement.prototype, 'showModal', { configurable: true, value(this: HTMLDialogElement) { this.open = true } })
  Object.defineProperty(HTMLDialogElement.prototype, 'close', { configurable: true, value(this: HTMLDialogElement) { this.open = false } })
})
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals() })
async function open() {
  render(<FindingsPage assessmentId={aid} findingId={finding.id} csrfToken="csrf-test" onExpired={vi.fn()} onTesting={vi.fn()} />)
  await screen.findByRole('heading', { name: finding.title })
}
it('shows both classification reports and both evidence groups without inventing Nikto risk', async () => {
  await open()
  const table = screen.getByRole('table')
  expect(within(table).getAllByText('Not provided')).toHaveLength(2)
  expect(within(table).getByText('Medium')).toBeVisible()
  expect(within(table).getByText('High')).toBeVisible()
  expect(document.querySelectorAll('.findings-source-evidence')).toHaveLength(2)
  expect(screen.getAllByText('Original Tool Output')).toHaveLength(2)
})
it('requires a severity reason, saves with revision and CSRF, then reads authoritative values', async () => {
  await open()
  fireEvent.click(screen.getByRole('button', { name: 'Edit Finding' }))
  const dialog = screen.getByRole('dialog', { name: 'Edit Finding' })
  fireEvent.change(within(dialog).getByLabelText('Severity'), { target: { value: 'High' } })
  fireEvent.click(within(dialog).getByRole('button', { name: 'Save Changes' }))
  expect(writes).toBe(0)
  expect(within(dialog).getByText('A reason is required when changing severity.')).toBeVisible()
  fireEvent.change(within(dialog).getByLabelText(/Reason for Severity Change/), { target: { value: 'Context increases impact' } })
  fireEvent.click(within(dialog).getByRole('button', { name: 'Save Changes' }))
  await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit Finding' })).not.toBeInTheDocument())
  expect(writes).toBe(1)
  expect(fetch).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ method: 'PATCH', headers: expect.objectContaining({ 'X-CSRF-Token': 'csrf-test' }), body: expect.stringContaining('"expected_revision":0') }))
  await waitFor(() => expect(document.querySelector('.findings-detail-heading')).toHaveTextContent('High'))
})
it('locks an uncertain save even when fields change, preventing automatic or duplicate submission', async () => {
  fail = true
  await open(); fireEvent.click(screen.getByRole('button', { name: 'Edit Finding' }))
  const dialog = screen.getByRole('dialog', { name: 'Edit Finding' })
  fireEvent.change(within(dialog).getByLabelText('Analyst Notes'), { target: { value: 'A note' } })
  fireEvent.click(within(dialog).getByRole('button', { name: 'Save Changes' }))
  expect(await within(dialog).findByRole('alert')).toHaveTextContent('Save outcome is unverified')
  fireEvent.change(within(dialog).getByLabelText('Analyst Notes'), { target: { value: 'Another note' } })
  expect(within(dialog).getByRole('button', { name: 'Save Changes' })).toBeDisabled()
  expect(writes).toBe(1)
})
