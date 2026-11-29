import { afterEach, expect, it, vi } from 'vitest'
import { getRecommendations, getRecommendedReceipt } from './testing'
import type { RecommendationData } from './testing'
import { assessmentId, dnsRecommendationData } from '../test-fixtures/testing'
function data() {
  const result: RecommendationData = dnsRecommendationData()
  const row = result.recommendations[0]
  row.suggested_tool = 'OWASP ZAP'; row.suggested_test = 'HTTP Response Passive Assessment'
  row.title = 'HTTP Response Passive Assessment'; row.service = 'http'; row.port = 80
  row.execution_status = 'pending_integration'; row.tool_integration_status = 'pending_integration'
  row.execution_unavailability_reason = 'tool_integration_pending'
  row.proposed_test = { id: 'http-response-passive-assessment', version: 1,
    name: row.suggested_test, tool: row.suggested_tool, description: 'Passive root response assessment',
    profile_id: 'zap-http-passive', definition_digest: 'b'.repeat(64) }
  return result
}
afterEach(() => vi.unstubAllGlobals())
it('validates the bounded ZAP proposal while keeping dispatch unavailable', async () => {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify(data()))))
  const result = await getRecommendations(assessmentId, new AbortController().signal)
  expect(result.recommendations[0].proposed_test?.profile_id).toBe('zap-http-passive')
  expect(result.recommendations[0].execution_available).toBe(false)
})
it.each(['zap-active', 'arbitrary-profile'])('rejects unsupported ZAP profile %s', async profile => {
  const value = data(); value.recommendations[0].proposed_test!.profile_id = profile
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify(value))))
  await expect(getRecommendations(assessmentId, new AbortController().signal)).rejects.toThrow()
})

it('accepts integrated passive proposals without treating them as dispatch grants', async () => {
  const value = data(); const row = value.recommendations[0]
  row.execution_status = 'requires_start_review'; row.tool_integration_status = 'integrated'
  row.execution_unavailability_reason = 'explicit_start_required'
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify(value))))
  const result = await getRecommendations(assessmentId, new AbortController().signal)
  expect(result.recommendations[0].execution_available).toBe(false)
  expect(result.execution_authorized).toBe(false)
})


it.each([1, 2])('reads profile-bound ZAP receipt version %s without scheduling', async version => {
  const receipt = { id: 'zap-job', assessment_id: assessmentId, recommendation_id: 'a'.repeat(64),
    tool: 'OWASP ZAP', profile_id: 'zap-http-passive', profile_version: version,
    status: 'Queued', already_requested: false, execution_authorized: false }
  const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify(receipt)))
  vi.stubGlobal('fetch', fetcher)
  expect(await getRecommendedReceipt(assessmentId, receipt.recommendation_id,
    new AbortController().signal)).toEqual(receipt)
  expect(fetcher.mock.calls[0][1]?.method).toBeUndefined()
})

it.each([0, 3, true, '2', null])('rejects unsupported ZAP receipt version %s', async version => {
  const receipt = { id: 'zap-job', assessment_id: assessmentId, recommendation_id: 'a'.repeat(64),
    tool: 'OWASP ZAP', profile_id: 'zap-http-passive', profile_version: version,
    status: 'Queued', already_requested: false, execution_authorized: false }
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify(receipt))))
  await expect(getRecommendedReceipt(assessmentId, receipt.recommendation_id,
    new AbortController().signal)).rejects.toThrow()
})
