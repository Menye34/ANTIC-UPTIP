export type StartMode = 'full' | 'partial'

export interface StartActivity {
  target_id: string
  profile_id: string
  version?: number
  scheduling_preparation?: { authorized_tcp_ports?: number[]; authorized_udp_ports?: number[]; target_value?: string }
  activity?: string
  tool?: string
  exclusion_code?: string
  reason?: string
  policy?: { reason_code: string; reason: string }
}

// Exact compression, not a sample: gaps and high ports remain visible.
export function formatTcpPorts(ports: number[]): string {
  if (!Array.isArray(ports) || !ports.length || ports.some(port =>
    !Number.isInteger(port) || port < 1 || port > 65535) || new Set(ports).size !== ports.length) return 'Unavailable'
  const sorted = [...ports].sort((a, b) => a - b)
  const groups: string[] = []
  for (let i = 0; i < sorted.length; i++) {
    const first = sorted[i]
    let last = first
    while (i + 1 < sorted.length && sorted[i + 1] === last + 1) last = sorted[++i]
    groups.push(last === first ? String(first) : last === first + 1 ? `${first}, ${last}` : `${first}–${last}`)
  }
  return groups.join(', ')
}

export interface StartExcludedTarget {
  target_id: string
  reasons: Array<{ code: string; message: string }>
}

export interface StartReview {
  mode: StartMode | null
  confirmation_possible: boolean
  review_token: string | null
  expires_at: string | null
  eligible_activities: StartActivity[]
  excluded_activities: StartActivity[]
  excluded_targets: StartExcludedTarget[]
}

export interface AssessmentReadiness {
  assessment_id: string
  lifecycle_status: string
  start_review_eligible: boolean
  start_review: StartReview
  reasons: Array<{ code: string; message: string }>
  targets: Array<{
    target_id: string
    value: string
    baseline_activities: Array<{
      profile_id: string
      start_review_eligible: boolean
    }>
  }>
}

export interface StartReceipt {
  authorization_id: string
  assessment_id: string
  lifecycle_status: 'Ready' | 'Testing'
  queued_execution_count: number
  queued_execution_ids: string[]
  testing_url: string
  excluded_activities: StartActivity[]
  excluded_targets: StartExcludedTarget[]
  mode: StartMode
  confirmed_at: string
  execution_authorized: false
  authorized_activity_count: number
  authorized_target_count: number
  excluded_activity_count: number
  excluded_target_count: number
}

export class AssessmentStartError extends Error {
  readonly status: number
  readonly code?: string

  constructor(
    status: number,
    code?: string,
  ) {
    super('Assessment Start request failed')
    this.status = status
    this.code = code
  }
}

export async function startRequest<T>(
  assessmentId: string,
  endpoint: string,
  signal: AbortSignal,
  options: RequestInit = {},
): Promise<T> {
  const response = await fetch(
    '/api/v1/assessments/' +
      encodeURIComponent(assessmentId) +
      endpoint,
    {
      ...options,
      credentials: 'same-origin',
      cache: 'no-store',
      signal: AbortSignal.any([
        signal,
        AbortSignal.timeout(15000),
      ]),
    },
  )

  if (!response.ok) {
    const result = await response.json().catch(() => null)
    throw new AssessmentStartError(
      response.status,
      result?.detail?.code ?? result?.code,
    )
  }

  return response.json() as Promise<T>
}

export function getAssessmentReadiness(
  assessmentId: string,
  signal: AbortSignal,
) {
  return startRequest<AssessmentReadiness>(
    assessmentId,
    '/readiness',
    signal,
  )
}

export interface TestingOverview {
  assessment_id: string
  lifecycle_status: 'Testing'
  counts: {
    total: number
    queued: number
    in_progress: number
    completed: number
    failed: number
    stopped: number
    blocked: number
    cancelled: number
  }
}

export async function getAssessmentTesting(assessmentId: string, signal: AbortSignal) {
  const result = await startRequest<TestingOverview>(assessmentId, '/testing', signal)
  const states = ['queued', 'in_progress', 'completed', 'failed', 'stopped', 'blocked', 'cancelled'] as const
  if (result.assessment_id !== assessmentId || result.lifecycle_status !== 'Testing' ||
      !result.counts || !Number.isInteger(result.counts.total) || result.counts.total < 0 ||
      states.some(state => !Number.isInteger(result.counts[state]) || result.counts[state] < 0) ||
      states.reduce((total, state) => total + result.counts[state], 0) !== result.counts.total) {
    throw new Error('Invalid Testing overview response.')
  }
  return result
}

export async function confirmAssessmentStart(
  assessmentId: string,
  csrfToken: string,
  review: StartReview,
  idempotencyKey: string,
  signal: AbortSignal,
) {
  if (
    !review.confirmation_possible ||
    !review.review_token ||
    !review.mode
  ) {
    throw new Error('Start Assessment confirmation is unavailable.')
  }

  const receipt = await startRequest<StartReceipt>(
    assessmentId,
    '/start',
    signal,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
        'Idempotency-Key': idempotencyKey,
      },
      body: JSON.stringify({
        review_token: review.review_token,
        mode: review.mode,
        confirmed: true,
      }),
    },
  )
  if (receipt.assessment_id !== assessmentId ||
      !['Ready', 'Testing'].includes(receipt.lifecycle_status) ||
      receipt.execution_authorized !== false ||
      !Number.isInteger(receipt.queued_execution_count) ||
      receipt.queued_execution_count < 0 ||
      !Array.isArray(receipt.queued_execution_ids) ||
      receipt.queued_execution_ids.length !== receipt.queued_execution_count) {
    throw new Error('Invalid Start confirmation receipt.')
  }
  return receipt
}

// Frontend route; never use the receipt's API URL as a browser destination.
export function assessmentTestingPath(assessmentId: string) {
  return '/analyst/assessments/' + encodeURIComponent(assessmentId) + '/testing'
}
