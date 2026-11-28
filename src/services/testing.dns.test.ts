import { afterEach, expect, it, vi } from 'vitest'
import { getRecommendations, startRecommendedTest, RecommendedStartUncertainError } from './testing'
import { assessmentId, dnsRecommendationData } from '../test-fixtures/testing'
const response = (value: unknown) => new Response(JSON.stringify(value), { headers: { 'Content-Type': 'application/json' } })
afterEach(() => vi.unstubAllGlobals())

it('validates DNS recommendations without treating review as execution authorization', async () => {
  const data = dnsRecommendationData('Accepted')
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response(data)))
  const result = await getRecommendations(assessmentId, new AbortController().signal)
  expect(result.recommendations[0].proposed_test?.profile_id).toBe('nmap-dns-identification')
  expect(result.execution_authorized).toBe(false)
  expect(result.recommendations[0].execution_available).toBe(false)
})

it.each([54, 5353])('rejects a DNS recommendation on unsupported port %s', async port => {
  const data = dnsRecommendationData()
  data.recommendations[0].port = port
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response(data)))
  await expect(getRecommendations(assessmentId, new AbortController().signal)).rejects.toThrow()
})

it('accepts only a profile-bound Nmap DNS receipt and sends no analyst arguments', async () => {
  const receipt = { id: 'dns-job', assessment_id: assessmentId, recommendation_id: 'a'.repeat(64),
    tool: 'Nmap', profile_id: 'nmap-dns-identification', profile_version: 1,
    status: 'Queued', already_requested: false, execution_authorized: false }
  const fetcher = vi.fn().mockResolvedValue(response(receipt)); vi.stubGlobal('fetch', fetcher)
  expect(await startRecommendedTest(assessmentId, receipt.recommendation_id, 'csrf',
    new AbortController().signal, 'b'.repeat(64))).toEqual(receipt)
  expect(JSON.parse(fetcher.mock.calls[0][1].body)).toEqual({ snapshot_digest: 'b'.repeat(64) })
  expect(fetcher.mock.calls[0][1].headers['X-CSRF-Token']).toBe('csrf')
})

it('rejects unrecognized Nmap receipts without automatically retrying POST', async () => {
  const fetcher = vi.fn().mockResolvedValue(response({ id: 'job', assessment_id: assessmentId,
    recommendation_id: 'a'.repeat(64), tool: 'Nmap', profile_id: 'arbitrary-scan', profile_version: 1,
    status: 'Queued', already_requested: false, execution_authorized: false }))
  vi.stubGlobal('fetch', fetcher)
  await expect(startRecommendedTest(assessmentId, 'a'.repeat(64), 'csrf',
    new AbortController().signal, 'b'.repeat(64))).rejects.toBeInstanceOf(RecommendedStartUncertainError)
  expect(fetcher.mock.calls.filter(([, options]) => options?.method === 'POST')).toHaveLength(1)
  expect(fetcher.mock.calls.filter(([url]) => String(url).endsWith('/start-receipt'))).toHaveLength(1)
})
