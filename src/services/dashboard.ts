export type DashboardAssessmentStatus =
  | 'Draft'
  | 'Ready'
  | 'Testing'
  | 'Finding Review'

export type DashboardToolState =
  | 'enabled'
  | 'disabled'
  | 'unavailable'
  | 'unknown'

export type DashboardAttentionKind =
  | 'findings_available'
  | 'testing_results_available'
  | 'deadline_approaching'
  | 'deadline_overdue'
  | 'testing_requires_attention'

export interface DashboardResponse {
  analyst: {
    username: string
  }

  summary: {
    active_assessments: number
    total_findings: number
    critical_high_findings: number
    testing_results: number
  }

  assessments: {
    id: string
    name: string
    status: DashboardAssessmentStatus
    current_work: string
    end_date: string | null
    updated_at: string
  }[]

  severity: {
    critical: number
    high: number
    medium: number
    low: number
  }

  tools: {
    name: string
    description: string
    state: DashboardToolState
  }[]

  recent_activity: {
    id: string
    assessment_id: string
    assessment_name: string
    event_type: string
    title: string
    occurred_at: string
  }[]

  attention: {
    id: string
    assessment_id: string
    assessment_name: string
    title: string
    kind: DashboardAttentionKind
  }[]

  generated_at: string
}

export class DashboardRequestError extends Error {
  readonly status: number

  constructor(status: number) {
    super('Dashboard request failed')
    this.status = status
  }
}

export async function getDashboard(
  signal: AbortSignal
): Promise<DashboardResponse> {
  const response = await fetch('/api/v1/analyst/dashboard', {
    method: 'GET',
    credentials: 'same-origin',
    cache: 'no-store',
    signal: AbortSignal.any([
      signal,
      AbortSignal.timeout(15000),
    ]),
  })

  if (!response.ok) {
    throw new DashboardRequestError(response.status)
  }

  return response.json() as Promise<DashboardResponse>
}
