import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import TestingPage from './TestingPage'
import { assessmentId, intelligentRecommendationData, testingData } from '../test-fixtures/testing'
import type { RecommendationData } from '../services/testing'
const initialShow = Object.getOwnPropertyDescriptor(HTMLDialogElement.prototype, 'showModal')
const initialClose = Object.getOwnPropertyDescriptor(HTMLDialogElement.prototype, 'close')
beforeEach(() => {
  Object.defineProperty(HTMLDialogElement.prototype, 'showModal', { configurable: true, value(this: HTMLDialogElement) { this.open = true } })
  Object.defineProperty(HTMLDialogElement.prototype, 'close', { configurable: true, value(this: HTMLDialogElement) { this.open = false } })
})
afterEach(() => {
  cleanup(); vi.unstubAllGlobals()
  if (initialShow) Object.defineProperty(HTMLDialogElement.prototype, 'showModal', initialShow)
  else Reflect.deleteProperty(HTMLDialogElement.prototype, 'showModal')
  if (initialClose) Object.defineProperty(HTMLDialogElement.prototype, 'close', initialClose)
  else Reflect.deleteProperty(HTMLDialogElement.prototype, 'close')
})
it('renders the ZAP proposal in the existing review workflow without enabling or launching it', async () => {
  const data: RecommendationData = intelligentRecommendationData()
  const row = data.recommendations[0]
  row.title = row.suggested_test = 'HTTP Response Passive Assessment'; row.suggested_tool = 'OWASP ZAP'
  row.reason = 'Passively assess the root response; this does not prove a web application.'
  row.explanation = [row.reason]
  row.proposed_test = { id: 'http-response-passive-assessment', name: row.title, tool: 'OWASP ZAP',
    version: 1, profile_id: 'zap-http-passive', definition_digest: 'c'.repeat(64), description: row.reason }
  const fetcher = vi.fn(async (input: RequestInfo | URL, options?: RequestInit) => {
    expect(options?.method).toBeUndefined()
    return { ok: true, status: 200, json: async () => String(input).endsWith('/recommendations') ? data : testingData(['Completed']) }
  })
  vi.stubGlobal('fetch', fetcher)
  render(<TestingPage assessmentId={assessmentId} onExpired={vi.fn()} csrfToken="csrf" />)
  fireEvent.click(screen.getByRole('tab', { name: /Recommendations/ }))
  expect(await screen.findByRole('heading', { name: row.title })).toBeVisible()
  expect(screen.getByLabelText('1 recommendations')).toBeVisible()
  fireEvent.click(screen.getByRole('button', { name: 'Review Recommendation' }))
  const dialog = screen.getByRole('dialog', { name: 'Review Recommendation' })
  expect(within(dialog).queryByRole('button', { name: 'Start Test' })).toBeNull()
  expect(within(dialog).getByRole('heading', { name: 'Source Test' })).toBeVisible()
  fireEvent.click(within(dialog).getByRole('button', { name: 'Close recommendation review' }))
  expect(fetcher.mock.calls.every(([, options]) => options?.method !== 'POST')).toBe(true)
})
