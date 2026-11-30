export interface AssessmentDraft {
  name: string
  description: string | null
  start_date: string | null
  end_date: string | null
}

export interface Assessment extends AssessmentDraft {
  id: string
  reference: string
  status: 'Draft' | 'Ready' | 'Testing' | 'Finding Review'
  lead_analyst: string
  created_by: string
  created_at: string
  scope_entry_count?: number
  target_count?: number
}

export class AssessmentRequestError extends Error {
  readonly status: number

  constructor(status: number) {
    super('Assessment request failed')
    this.status = status
  }
}

async function request(path: string, options: RequestInit): Promise<Assessment> {
  const response = await fetch('/api/v1/assessments' + path, {
    ...options,
    credentials: 'same-origin',
    signal: options.signal
      ? AbortSignal.any([options.signal, AbortSignal.timeout(15000)])
      : AbortSignal.timeout(15000),
  })
  if (!response.ok) throw new AssessmentRequestError(response.status)
  return response.json()
}

export function createAssessment(draft: AssessmentDraft, csrfToken: string, idempotencyKey: string, signal: AbortSignal) {
  return request('', {
    method: 'POST',
    signal,
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken, 'Idempotency-Key': idempotencyKey },
    body: JSON.stringify(draft),
  })
}

export function getAssessment(id: string, signal: AbortSignal) {
  return request('/' + encodeURIComponent(id), { signal })
}


export type AssessmentListItem = {
  id: string
  reference: string
  name: string
  status: Assessment['status']
  lead_analyst: string
  end_date: string | null
  updated_at: string
}

export async function listAssessments(
  signal?: AbortSignal,
): Promise<AssessmentListItem[]> {
  const response = await fetch('/api/v1/assessments', {
    method: 'GET',
    credentials: 'same-origin',
    cache: 'no-store',
    signal: signal
      ? AbortSignal.any([signal, AbortSignal.timeout(15000)])
      : AbortSignal.timeout(15000),
  })

  if (!response.ok) {
    throw new AssessmentRequestError(response.status)
  }

  return response.json()
}
