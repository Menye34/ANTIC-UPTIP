import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import TestingPage from './TestingPage'
import { assessmentId, multiRecommendationData, testingData } from '../test-fixtures/testing'

beforeEach(() => {
  Object.defineProperty(HTMLDialogElement.prototype, 'showModal', { configurable: true, value(this: HTMLDialogElement) { this.open = true } })
  Object.defineProperty(HTMLDialogElement.prototype, 'close', { configurable: true, value(this: HTMLDialogElement) { this.open = false } })
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })
const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status })
it.each([1, 2, 3])('reviews and explicitly queues %i selected tests with separate receipts and unchanged CSRF/digest contracts', async count => {
  const data = multiRecommendationData(count)
  const writes: Array<{ url: string; body: Record<string, string> }> = []
  const fetcher = vi.fn(async (input: RequestInfo | URL, options?: RequestInit) => {
    const url = String(input)
    if (options?.method === 'POST') {
      expect(new Headers(options.headers).get('X-CSRF-Token')).toBe('csrf')
      const body = JSON.parse(String(options.body))
      writes.push({ url, body })
      if (url.endsWith('/decisions')) {
        const row = data.recommendations.find(r => r.id === body.recommendation_id)!
        row.decision = 'Reviewed'; row.review_outcome = body.review_outcome
        data.decision_counts.reviewed++; data.decision_counts.pending_review--; data.decision_counts.pending_completion--
        return json({ assessment_id: assessmentId, recommendation_id: row.id, decision: 'Reviewed' })
      }
      const row = data.recommendations.find(r => url.includes(r.id))!
      expect(body).toEqual({ snapshot_digest: row.id })
      return json({ id: `job-${row.id}`, assessment_id: assessmentId, recommendation_id: row.id,
        status: 'Queued', tool: row.suggested_tool, profile_id: row.proposed_test?.profile_id,
        profile_version: row.suggested_tool === 'OWASP ZAP' ? 2 : 1, already_requested: false, execution_authorized: false }, 202)
    }
    if (url.endsWith('/recommendations')) return json(data)
    if (url.endsWith('/start-readiness')) {
      const row = data.recommendations.find(r => url.includes(r.id))!
      return json({ assessment_id: assessmentId, recommendation_id: row.id, ready: true,
        reason_code: 'ready', snapshot_digest: row.id, endpoint: `tcp://${row.target}:${row.port}`, configured_profile: row.title })
    }
    return json(testingData(['Completed', 'Completed', 'Completed']))
  })
  vi.stubGlobal('fetch', fetcher)
  render(<TestingPage assessmentId={assessmentId} csrfToken="csrf" onExpired={vi.fn()} />)
  fireEvent.click(screen.getByRole('tab', { name: /Recommendations/ }))
  fireEvent.click(await screen.findByRole('button', { name: count === 1 ? 'Review Recommendation' : `Review Recommendations (${count})` }))
  const review = screen.getByRole('dialog')
  expect(within(review).getAllByRole('checkbox')).toHaveLength(count)
  fireEvent.click(within(review).getByRole('button', { name: count === 1 ? 'Accept' : `Accept Selected (${count})` }))
  const start = await screen.findByRole('dialog', { name: count === 1 ? 'Start Test' : 'Start Selected Tests' })
  await waitFor(() => expect(within(start).getAllByText('Ready to Start')).toHaveLength(count))
  expect(writes).toHaveLength(count)
  expect(writes.every(w => w.url.endsWith('/decisions'))).toBe(true)
  fireEvent.click(within(start).getByRole('button', { name: count === 1 ? 'Start Test' : `Start Selected Tests (${count})` }))
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  expect(writes.filter(w => w.url.endsWith('/start'))).toHaveLength(count)
  expect(screen.getByRole('tab', { name: 'Test Activity' })).toHaveAttribute('aria-selected', 'true')
})
