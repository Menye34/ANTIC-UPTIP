export type AuditStatus =
  | 'Success'
  | 'Failed'
  | 'Blocked'
  | 'Cancelled'
  | 'Pending'
  | 'In Progress'
  | 'Unknown'

export interface AuditEvent {
  id: string
  occurred_at: string
  event_type: string
  activity: string
  activity_type: string
  assessment_id: string
  assessment_name: string
  actor_id: string | null
  performed_by: string
  actor_type: 'User' | 'System' | 'Unknown'
  status: AuditStatus
}

export interface AuditResource {
  label: string
  value: string
}

export interface AuditEventDetails extends AuditEvent {
  resources: AuditResource[]
  description: string
}

export interface AuditFilterOptions {
  assessments: {
    id: string
    name: string
  }[]
  activity_types: string[]
  statuses: AuditStatus[]
}

export interface AuditLogResponse {
  events: AuditEvent[]
  filters: AuditFilterOptions
  total: number
  page: number
  page_size: number
  total_pages: number
}

export interface AuditFilters {
  search: string
  assessment_id: string
  activity_type: string
  date_range: string
  status: string
}

export const defaultAuditFilters: AuditFilters = {
  search: '',
  assessment_id: '',
  activity_type: '',
  date_range: '',
  status: '',
}

export const AUDIT_PAGE_SIZE = 10


const AUDIT_LOG_ENDPOINT = '/api/v1/analyst/audit-log'

export class AuditLogRequestError extends Error {
  readonly status: number

  constructor(status: number) {
    super('Audit Log request failed')
    this.name = 'AuditLogRequestError'
    this.status = status
  }
}

async function request<T>(
  path: string,
  signal?: AbortSignal,
): Promise<T> {
  const response = await fetch(
    AUDIT_LOG_ENDPOINT + path,
    {
      method: 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: {
        Accept: 'application/json',
      },
      signal: signal
        ? AbortSignal.any([
            signal,
            AbortSignal.timeout(15000),
          ])
        : AbortSignal.timeout(15000),
    },
  )

  if (!response.ok) {
    throw new AuditLogRequestError(response.status)
  }

  return response.json() as Promise<T>
}

export function getAuditEvents(
  filters: AuditFilters,
  page = 1,
  signal?: AbortSignal,
  pageSize = AUDIT_PAGE_SIZE,
): Promise<AuditLogResponse> {
  const params = new URLSearchParams({
    page: String(page),
    page_size: String(pageSize),
  })

  for (const [key, value] of Object.entries(filters)) {
    if (value.trim()) {
      params.set(key, value.trim())
    }
  }

  return request<AuditLogResponse>(
    '?' + params.toString(),
    signal,
  )
}

export function getAuditEventDetails(
  eventId: string,
  signal?: AbortSignal,
): Promise<AuditEventDetails> {
  return request<AuditEventDetails>(
    '/' + encodeURIComponent(eventId),
    signal,
  )
}
