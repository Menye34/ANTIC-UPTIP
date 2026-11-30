import { useState } from 'react'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import StartSelectedTests from './StartSelectedTests'
import { intelligentRecommendationData } from '../test-fixtures/testing'
import { AssessmentStartError } from '../services/assessmentStart'
import { getRecommendations, getRecommendedStartReadiness, getRecommendedReceipt, startRecommendedTest } from '../services/testing'
vi.mock('../services/testing', () => ({ getRecommendations: vi.fn(), getRecommendedStartReadiness: vi.fn(), getRecommendedReceipt: vi.fn(), startRecommendedTest: vi.fn() }))
const base = intelligentRecommendationData('Accepted').recommendations[0]
const rows = [base, { ...base, id: 'b'.repeat(64), title: 'HTTP Response Passive Assessment', suggested_tool: 'OWASP ZAP',
  proposed_test: { ...base.proposed_test!, name: 'HTTP Response Passive Assessment' } }]
const closed = vi.fn(), started = vi.fn(), changed = vi.fn(), expired = vi.fn()
function Wrapper({ count = 2 }: { count?: number }) {
  const [operations, setOperations] = useState<Record<string, 'idle' | 'confirmed' | 'uncertain'>>({})
  return <StartSelectedTests assessmentId="assessment" items={rows.slice(0, count)} csrfToken="csrf" operations={operations}
    onOperationChange={(id, phase) => setOperations(old => ({ ...old, [id]: phase }))}
    onClose={closed} onStarted={started} onChanged={changed} onExpired={expired} />
}
beforeEach(() => {
  vi.resetAllMocks()
  Object.defineProperty(HTMLDialogElement.prototype, 'showModal', { configurable: true, value(this: HTMLDialogElement) { this.open = true } })
  Object.defineProperty(HTMLDialogElement.prototype, 'close', { configurable: true, value(this: HTMLDialogElement) { this.open = false } })
  vi.mocked(getRecommendations).mockResolvedValue({ recommendations: rows } as never)
  vi.mocked(getRecommendedStartReadiness).mockImplementation(async (_, id) => ({ assessment_id: 'assessment', recommendation_id: id,
    ready: true, reason_code: 'ready', snapshot_digest: id, endpoint: 'https://192.0.2.1:443/', configured_profile: `Profile ${id[0]}` }))
  vi.mocked(startRecommendedTest).mockResolvedValue({ status: 'Queued' } as never)
  vi.mocked(getRecommendedReceipt).mockResolvedValue({ status: 'Queued' } as never)
})
afterEach(() => { cleanup(); vi.useRealTimers() })
async function ready() { await waitFor(() => expect(screen.getAllByText('Ready to Start')).toHaveLength(2)) }
it('displays per-test server configuration and queues both only on explicit confirmation', async () => {
  render(<Wrapper />); await ready()
  expect(screen.getByText('Profile: Profile a')).toBeVisible()
  expect(screen.getByText('Profile: Profile b')).toBeVisible()
  expect(startRecommendedTest).not.toHaveBeenCalled()
  const button = screen.getByRole('button', { name: 'Start Selected Tests (2)' })
  fireEvent.click(button); fireEvent.click(button)
  await waitFor(() => expect(started).toHaveBeenCalledOnce())
  expect(vi.mocked(startRecommendedTest).mock.calls.map(c => [c[1], c[2], c[4]])).toEqual(rows.map(r => [r.id, 'csrf', r.id]))
  expect(closed).toHaveBeenCalledOnce()
})
it('keeps the same confirmation for one test', async () => {
  render(<Wrapper count={1} />)
  expect(await screen.findByText('Ready to Start')).toBeVisible()
  expect(screen.getByRole('dialog', { name: 'Start Test' })).toBeVisible()
  expect(screen.getByRole('button', { name: 'Start Test' })).toBeEnabled()
})
it('blocks the entire confirmation when one selected test is not authorized', async () => {
  vi.mocked(getRecommendedStartReadiness).mockImplementation(async (_, id) => ({ assessment_id: 'assessment', recommendation_id: id,
    ready: id === base.id, reason_code: 'scope_changed', snapshot_digest: id, endpoint: 'tcp://192.0.2.1:53', configured_profile: 'Server profile' }))
  render(<Wrapper />)
  expect(await screen.findByText('Unavailable — scope_changed')).toBeVisible()
  expect(screen.getByRole('button', { name: 'Start Selected Tests (2)' })).toBeDisabled()
  expect(startRecommendedTest).not.toHaveBeenCalled()
})
it('preserves a confirmed first request and recovers the second with GET only', async () => {
  vi.mocked(startRecommendedTest).mockResolvedValueOnce({ status: 'Queued' } as never).mockRejectedValueOnce(new Error('lost response'))
  render(<Wrapper />); await ready()
  fireEvent.click(screen.getByRole('button', { name: 'Start Selected Tests (2)' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('Scheduling stopped')
  expect(screen.getByText(/Request confirmed/)).toBeVisible()
  expect(screen.getByText('Scheduling outcome unverified')).toBeVisible()
  expect(started).not.toHaveBeenCalled()
  expect(screen.getByRole('button', { name: 'Start Selected Tests (2)' })).toBeDisabled()
  fireEvent.click(screen.getByRole('button', { name: 'Check scheduling status' }))
  await waitFor(() => expect(started).toHaveBeenCalledOnce())
  expect(getRecommendedReceipt).toHaveBeenCalledExactlyOnceWith('assessment', rows[1].id, expect.any(AbortSignal))
  expect(startRecommendedTest).toHaveBeenCalledTimes(2)
})
it('does not continue to later tests after an uncertain first request', async () => {
  vi.mocked(startRecommendedTest).mockRejectedValueOnce(new Error('lost response'))
  vi.mocked(getRecommendedReceipt).mockRejectedValueOnce(new Error('not recorded'))
  render(<Wrapper />); await ready()
  fireEvent.click(screen.getByRole('button', { name: 'Start Selected Tests (2)' }))
  await screen.findByRole('alert')
  fireEvent.click(screen.getByRole('button', { name: 'Check scheduling status' }))
  expect(await screen.findByText(/No authoritative receipt/)).toBeVisible()
  expect(startRecommendedTest).toHaveBeenCalledTimes(1)
  expect(started).not.toHaveBeenCalled()
})
it('allows a fresh review after a definite rejection without resubmitting a confirmed request', async () => {
  vi.mocked(startRecommendedTest).mockResolvedValueOnce({ status: 'Queued' } as never).mockRejectedValueOnce(new AssessmentStartError(409, 'stale'))
  render(<Wrapper />); await ready()
  fireEvent.click(screen.getByRole('button', { name: 'Start Selected Tests (2)' }))
  await screen.findByRole('alert')
  expect(screen.getByRole('button', { name: 'Start Selected Tests (2)' })).toBeDisabled()
  fireEvent.click(screen.getByRole('button', { name: 'Refresh readiness' }))
  await waitFor(() => expect(screen.getByRole('button', { name: 'Start Selected Tests (2)' })).toBeEnabled())
  fireEvent.click(screen.getByRole('button', { name: 'Start Selected Tests (2)' }))
  await waitFor(() => expect(started).toHaveBeenCalledOnce())
  expect(vi.mocked(startRecommendedTest).mock.calls.map(c => c[1])).toEqual([rows[0].id, rows[1].id, rows[1].id])
})
it('refuses to start if persisted acceptance is revoked', async () => {
  vi.mocked(getRecommendations).mockResolvedValue({ recommendations: [{ ...base, review_outcome: 'Rejected' }, rows[1]] } as never)
  render(<Wrapper />)
  expect(await screen.findByText(/Recommendation is no longer accepted/)).toBeVisible()
  expect(screen.getByRole('button', { name: 'Start Selected Tests (2)' })).toBeDisabled()
})
it('does not let a changed snapshot silently replace the reviewed plan', async () => {
  vi.useFakeTimers()
  render(<Wrapper />)
  await act(async () => { await Promise.resolve() })
  expect(screen.getAllByText('Ready to Start')).toHaveLength(2)
  vi.mocked(getRecommendedStartReadiness).mockImplementation(async (_, id) => ({ assessment_id: 'assessment', recommendation_id: id,
    ready: true, reason_code: 'ready', snapshot_digest: 'c'.repeat(64), endpoint: 'new endpoint', configured_profile: 'new profile' }))
  await act(async () => { await vi.advanceTimersByTimeAsync(5000) })
  expect(screen.getAllByText(/The reviewed configuration changed/)).toHaveLength(2)
  expect(screen.queryByText('new endpoint')).toBeNull()
  expect(screen.getByRole('button', { name: 'Start Selected Tests (2)' })).toBeDisabled()
  expect(startRecommendedTest).not.toHaveBeenCalled()
})

it('reads existing receipts after reopening and never retries a historical Blocked execution', async () => {
  vi.mocked(getRecommendedStartReadiness).mockImplementation(async (_, id) => ({ assessment_id: 'assessment', recommendation_id: id,
    ready: id !== base.id, reason_code: id === base.id ? 'recommended_already_requested' : 'ready', snapshot_digest: id,
    endpoint: 'https://192.0.2.1:443/', configured_profile: 'Server profile' }))
  vi.mocked(getRecommendedReceipt).mockResolvedValue({ status: 'Blocked' } as never)
  render(<Wrapper />)
  expect(await screen.findByText('Request confirmed · Blocked')).toBeVisible()
  await waitFor(() => expect(screen.getByRole('button', { name: 'Start Selected Tests (2)' })).toBeEnabled())
  fireEvent.click(screen.getByRole('button', { name: 'Start Selected Tests (2)' }))
  await waitFor(() => expect(started).toHaveBeenCalledOnce())
  expect(vi.mocked(startRecommendedTest).mock.calls.map(c => c[1])).toEqual([rows[1].id])
})
