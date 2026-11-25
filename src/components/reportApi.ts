import type {
  GeneratedReport,
  ReportType,
  ReportFormat,
} from './ReportPage'

type ReportMetadata = {
  id: string
  assessment_id: string
  name: string
  report_type: ReportType
  format: ReportFormat
  generated_at: string
  filename: string
  media_type: string
  size_bytes: number
  artifact_digest: string
  status: 'Generated'
}

export class ReportApiError extends Error {
  readonly status: number

  constructor(
    status: number,
    message: string,
  ) {
    super(message)
    this.name = 'ReportApiError'
    this.status = status
  }
}

function reportPath(
  assessmentId: string,
  reportId?: string,
): string {
  const base =
    '/api/v1/assessments/' +
    encodeURIComponent(assessmentId) +
    '/reports'

  return reportId
    ? base + '/' + encodeURIComponent(reportId)
    : base
}

async function request(
  path: string,
  options: RequestInit = {},
): Promise<Response> {
  const response = await fetch(path, {
    ...options,
    credentials: 'include',
    cache: 'no-store',
  })

  if (!response.ok) {
    const messages: Record<number, string> = {
      401: 'Your session has expired.',
      403: 'You are not authorized to perform this action.',
      404: 'The requested report or assessment was not found.',
      409: 'The assessment is not ready for report generation.',
      415: 'Preview is unavailable for this report format.',
      422: 'The report request is invalid.',
      503: 'The report service is temporarily unavailable.',
    }

    throw new ReportApiError(
      response.status,
      messages[response.status] ||
        'The report request could not be completed.',
    )
  }

  return response
}

function mapReport(data: ReportMetadata): GeneratedReport {
  return {
    id: data.id,
    name: data.name,
    type: data.report_type,
    format: data.format,
    generatedAt: data.generated_at,
  }
}

export async function listReports(
  assessmentId: string,
  signal?: AbortSignal,
): Promise<GeneratedReport[]> {
  const response = await request(
    reportPath(assessmentId),
    { signal },
  )

  const data: ReportMetadata[] = await response.json()
  return data.map(mapReport)
}

export async function generateReport(
  assessmentId: string,
  type: ReportType,
  format: ReportFormat,
  csrfToken: string,
  signal?: AbortSignal,
): Promise<GeneratedReport> {
  const response = await request(
    reportPath(assessmentId),
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify({
        report_type: type,
        format,
      }),
      signal,
    },
  )

  return mapReport(await response.json())
}

export async function getReport(
  assessmentId: string,
  reportId: string,
  signal?: AbortSignal,
): Promise<GeneratedReport> {
  const response = await request(
    reportPath(assessmentId, reportId),
    { signal },
  )

  return mapReport(await response.json())
}

export async function getReportArtifact(
  assessmentId: string,
  reportId: string,
  action: 'preview' | 'download',
  csrfToken: string,
  signal?: AbortSignal,
): Promise<{ blob: Blob; filename: string }> {
  const response = await request(
    reportPath(assessmentId, reportId) + '/' + action,
    {
      method: 'POST',
      headers: {
        'X-CSRF-Token': csrfToken,
      },
      signal,
    },
  )

  const disposition =
    response.headers.get('Content-Disposition') || ''

  const filename =
    disposition.match(/filename="([A-Za-z0-9_.-]+)"/)?.[1] ||
    'UPTIP-report'

  return {
    blob: await response.blob(),
    filename,
  }
}
