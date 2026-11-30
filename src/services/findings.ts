import { AssessmentRequestError } from './assessments'

export type FindingSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational' | 'Unclassified'

export interface FindingSummary {
  id: string
  title: string
  severity: FindingSeverity
  affected_target: string
  source: string
  sources?: string[]
  review_status?: 'Needs Review' | 'Reviewed' | 'Not Required'
  revision?: number
}

export interface FindingsOverview {
  assessment_id: string
  lifecycle_status: string
  total: number
  counts: Record<FindingSeverity, number>
  findings: FindingSummary[]
}

export interface FindingDetail extends FindingSummary {
  source_test: string
  description: string
  impact: string
  security_control: string
  observed_condition: string
  detected_issue: string
  remediation: string
  classifications?: Array<{ source: string; reported_severity: FindingSeverity | null; confidence: number | null; observation_id: string }>
  evidence?: Array<{ source: string; source_test: string; observation_id: string; evidence_id: string; detected_issue: string; content: string; original_output_url: string; workflow: string }>
  severity_reason?: string
  classification_conflict?: boolean
  analyst_notes?: string
}


const severities: FindingSeverity[] = ['Critical', 'High', 'Medium', 'Low', 'Informational', 'Unclassified']
function validMetadata(row: FindingSummary & Partial<FindingDetail>, assessmentId: string) {
  const text = (value: unknown): value is string => typeof value === 'string' && value.trim().length > 0
  if (!severities.includes(row.severity)) throw new Error('Invalid finding severity')
  if (row.sources !== undefined && (!Array.isArray(row.sources) || !row.sources.length || !row.sources.every(text))) throw new Error('Invalid finding sources')
  if (row.review_status !== undefined && !['Needs Review', 'Reviewed', 'Not Required'].includes(row.review_status)) throw new Error('Invalid finding review status')
  if (row.revision !== undefined && (!Number.isSafeInteger(row.revision) || row.revision < 0)) throw new Error('Invalid finding revision')
  if (row.classifications !== undefined && (!Array.isArray(row.classifications) || !row.classifications.every(c =>
    c && text(c.source) && text(c.observation_id) && (c.reported_severity === null || severities.includes(c.reported_severity))
    && (c.confidence === null || Number.isInteger(c.confidence) && c.confidence >= 0 && c.confidence <= 4)))) throw new Error('Invalid classification metadata')
  if (row.evidence !== undefined && (!Array.isArray(row.evidence) || !row.evidence.every(e => e && text(e.source)
    && text(e.observation_id) && text(e.evidence_id) && typeof e.content === 'string' && text(e.source_test)
    && text(e.detected_issue) && typeof e.original_output_url === 'string'
    && e.original_output_url.startsWith('/api/v1/assessments/' + encodeURIComponent(assessmentId) + '/testing/executions/')))) throw new Error('Invalid evidence metadata')
  if (row.analyst_notes !== undefined && typeof row.analyst_notes !== 'string') throw new Error('Invalid analyst notes')
  return row
}

async function get<T>(path: string, signal: AbortSignal): Promise<T> {
  const response = await fetch('/api/v1/assessments/' + path, {
    credentials: 'same-origin',
    signal: AbortSignal.any([signal, AbortSignal.timeout(15000)]),
  })
  if (!response.ok) throw new AssessmentRequestError(response.status)
  return response.json() as Promise<T>
}

export async function getFindingsOverview(assessmentId: string, signal: AbortSignal) {
  const value = await get<FindingsOverview>(encodeURIComponent(assessmentId) + '/findings', signal)
  if (!Array.isArray(value.findings)) throw new Error('Invalid findings overview')
  value.findings.forEach(row => validMetadata(row, assessmentId))
  return value
}

export async function getFindingDetail(assessmentId: string, findingId: string, signal: AbortSignal) {
  const value = await get<FindingDetail>(encodeURIComponent(assessmentId) + '/findings/' + encodeURIComponent(findingId), signal)
  validMetadata(value, assessmentId)
  return value
}


export async function updateFinding(assessmentId: string, findingId: string, body: {
  expected_revision: number; severity: string; impact: string; remediation: string; analyst_notes: string; reason: string
}, csrfToken: string, signal: AbortSignal): Promise<FindingDetail> {
  const response = await fetch('/api/v1/assessments/' + encodeURIComponent(assessmentId) + '/findings/' + encodeURIComponent(findingId), {
    method: 'PATCH', credentials: 'same-origin', signal: AbortSignal.any([signal, AbortSignal.timeout(15000)]),
    headers: { 'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  })
  if (!response.ok) throw new AssessmentRequestError(response.status)
  return response.json() as Promise<FindingDetail>
}

export async function getFindingOutput(assessmentId: string, url: string, signal: AbortSignal): Promise<string> {
  const prefix = '/api/v1/assessments/' + encodeURIComponent(assessmentId) + '/testing/executions/'
  if (!url.startsWith(prefix) || !/^[^/?#]+\/evidence\/[^/?#]+$/.test(url.slice(prefix.length))) throw new Error('Invalid evidence link')
  const response = await fetch(url, { credentials: 'same-origin', signal: AbortSignal.any([signal, AbortSignal.timeout(15000)]) })
  if (!response.ok) throw new AssessmentRequestError(response.status)
  const value = await response.json()
  const [execution, , evidence] = url.slice(prefix.length).split('/')
  if (value.assessment_id !== assessmentId || value.execution_id !== execution || value.evidence_id !== evidence
      || typeof value.content !== 'string' || value.content.length > 5 * 1024 * 1024 || value.partial !== false
      || typeof value.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(value.sha256)) throw new Error('Invalid evidence response')
  return value.content
}
