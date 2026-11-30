import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import RecommendationSelection from './RecommendationSelection'
import { groupRecommendations } from './recommendationPresentation'
import { intelligentRecommendationData } from '../test-fixtures/testing'
import { getRecommendations } from '../services/testing'
import { decideRecommendation } from '../services/testingCompletion'
import type { Recommendation } from '../services/testing'
vi.mock('../services/testing', () => ({ getRecommendations: vi.fn() }))
vi.mock('../services/testingCompletion', () => ({ decideRecommendation: vi.fn() }))
const accepted = vi.fn(), closed = vi.fn(), expired = vi.fn(), changed = vi.fn()
function items(count: number): Recommendation[] {
  const base = intelligentRecommendationData().recommendations[0]
  return Array.from({ length: count }, (_, i) => ({ ...base, id: String(i + 1).repeat(64), title: `Assessment ${i + 1}`,
    proposed_test: { ...base.proposed_test!, name: `Assessment ${i + 1}`, tool: i === 1 ? 'OWASP ZAP' : 'Nikto',
      profile_id: i === 1 ? 'zap-http-passive' : base.proposed_test!.profile_id } }))
}
function open(rows: Recommendation[], csrfToken = 'csrf') {
  return render(<RecommendationSelection assessmentId="assessment" items={rows} csrfToken={csrfToken}
    onAccepted={accepted} onClose={closed} onExpired={expired} onChanged={changed} />)
}
beforeEach(() => {
  vi.clearAllMocks()
  Object.defineProperty(HTMLDialogElement.prototype, 'showModal', { configurable: true, value(this: HTMLDialogElement) { this.open = true } })
  Object.defineProperty(HTMLDialogElement.prototype, 'close', { configurable: true, value(this: HTMLDialogElement) { this.open = false } })
})
afterEach(cleanup)
it.each([1, 2, 4])('uses a selectable list for %i tests without alternative actions or execution writes', count => {
  open(items(count))
  expect(screen.getAllByRole('checkbox')).toHaveLength(count)
  expect(screen.getByText(`${count} of ${count} selected`)).toBeVisible()
  expect(screen.queryByText('Choose Alternative')).toBeNull()
  expect(screen.queryByText('Acceptance does not start execution.')).toBeNull()
  expect(decideRecommendation).not.toHaveBeenCalled()
  expect(accepted).not.toHaveBeenCalled()
})
it('groups by target identity, service and port rather than tool or title', () => {
  const rows = items(3); rows[2].port = 53
  expect(groupRecommendations(rows).map(g => g.length)).toEqual([2, 1])
  rows[1].target_id = 'different-target'
  expect(groupRecommendations(rows)).toHaveLength(3)
})
it('selects a subset and advances only after its individual decisions are verified', async () => {
  const rows = items(3)
  vi.mocked(decideRecommendation).mockResolvedValue(undefined as never)
  vi.mocked(getRecommendations).mockResolvedValue({ recommendations: rows.map(r => ({ ...r, decision: 'Reviewed', review_outcome: 'Accepted' })) } as never)
  open(rows)
  fireEvent.click(screen.getByRole('checkbox', { name: 'Select Assessment 2' }))
  fireEvent.click(screen.getByRole('button', { name: 'Accept Selected (2)' }))
  await waitFor(() => expect(accepted).toHaveBeenCalledWith([rows[0].id, rows[2].id]))
  expect(vi.mocked(decideRecommendation).mock.calls.map(c => c[1])).toEqual([rows[0].id, rows[2].id])
  expect(getRecommendations).toHaveBeenCalledTimes(2)
  expect(closed).not.toHaveBeenCalled()
})
it('can clear/select all and refuses an empty selection or missing CSRF', () => {
  open(items(2), '')
  fireEvent.click(screen.getByRole('button', { name: 'Deselect all' }))
  expect(screen.getByRole('button', { name: 'Accept Selected (0)' })).toBeDisabled()
  fireEvent.click(screen.getByRole('button', { name: 'Select all' }))
  expect(screen.getByRole('button', { name: 'Accept Selected (2)' })).toBeDisabled()
  expect(decideRecommendation).not.toHaveBeenCalled()
})
it('stops at a lost decision response and never writes the next selection or retries', async () => {
  const rows = items(3)
  vi.mocked(decideRecommendation).mockResolvedValueOnce(undefined as never).mockRejectedValueOnce(new Error('lost'))
  vi.mocked(getRecommendations).mockResolvedValue({ recommendations: [{ ...rows[0], decision: 'Reviewed', review_outcome: 'Accepted' }] } as never)
  open(rows)
  const accept = screen.getByRole('button', { name: 'Accept Selected (3)' })
  fireEvent.click(accept); fireEvent.click(accept)
  expect(await screen.findByRole('alert')).toHaveTextContent('1 of 3 decisions verified')
  expect(decideRecommendation).toHaveBeenCalledTimes(2)
  expect(accept).toBeDisabled(); expect(accepted).not.toHaveBeenCalled()
  expect(screen.getAllByRole('checkbox').every(c => (c as HTMLInputElement).disabled)).toBe(true)
})
it('freezes the reviewed selection when polling adds another recommendation', () => {
  const view = open(items(1))
  view.rerender(<RecommendationSelection assessmentId="assessment" items={items(2)} csrfToken="csrf"
    onAccepted={accepted} onClose={closed} onExpired={expired} onChanged={changed} />)
  expect(screen.getAllByRole('checkbox')).toHaveLength(1)
})
it('rejects selected tests without opening Start and reads back the saved outcome', async () => {
  const rows = items(2)
  vi.mocked(decideRecommendation).mockResolvedValue(undefined as never)
  vi.mocked(getRecommendations).mockResolvedValue({ recommendations: rows.map(r => ({ ...r, decision: 'Reviewed', review_outcome: 'Rejected' })) } as never)
  open(rows)
  fireEvent.click(screen.getByRole('button', { name: 'Reject Selected' }))
  await waitFor(() => expect(closed).toHaveBeenCalledOnce())
  expect(accepted).not.toHaveBeenCalled()
  expect(decideRecommendation).toHaveBeenCalledTimes(2)
})
it('does not enable a host-only observation as an executable test', () => {
  const row = { ...items(1)[0], kind: 'review_host_discovery', proposed_test: undefined } as Recommendation
  open([row])
  expect(within(screen.getByRole('dialog')).getByRole('button', { name: 'Accept' })).toBeDisabled()
})
