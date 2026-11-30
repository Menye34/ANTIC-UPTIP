import type { AnalystDashboardData } from '../components/AnalystDashboard'
import type {
  DashboardResponse,
  DashboardAssessmentStatus,
  DashboardToolState,
  DashboardAttentionKind,
} from './dashboard'

const assessmentStages: Record<DashboardAssessmentStatus, string> = {
  Draft: 'Draft',
  Ready: 'Ready',
  Testing: 'Testing',
  'Finding Review': 'Findings Available',
}

const assessmentActions: Record<DashboardAssessmentStatus, string> = {
  Draft: 'Continue Setup',
  Ready: 'Open Assessment',
  Testing: 'Continue Testing',
  'Finding Review': 'View Findings',
}

const toolStatuses: Record<
  DashboardToolState,
  AnalystDashboardData['tools'][number]['status']
> = {
  enabled: 'Available',
  disabled: 'Disabled',
  unavailable: 'Connection problem',
  unknown: 'Status unknown',
}

const attentionActions: Record<DashboardAttentionKind, string> = {
  findings_available: 'View Findings',
  testing_results_available: 'Continue Testing',
  testing_requires_attention: 'Continue Testing',
  deadline_approaching: 'Open Assessment',
  deadline_overdue: 'Open Assessment',
}

function formatDate(value: string | null): string {
  if (!value) return '—'

  const date = new Date(value + 'T00:00:00Z')

  if (Number.isNaN(date.getTime())) return '—'

  return new Intl.DateTimeFormat('en-GB', {
    day: 'numeric',
    month: 'short',
    timeZone: 'UTC',
  }).format(date)
}

function relativeTime(value: string, reference: string): string {
  const timestamp = new Date(value).getTime()
  const now = new Date(reference).getTime()

  if (!Number.isFinite(timestamp) || !Number.isFinite(now)) {
    return '—'
  }

  const minutes = Math.max(0, Math.floor((now - timestamp) / 60000))

  if (minutes < 1) return 'Just now'
  if (minutes < 60) return `${minutes} min ago`

  const hours = Math.floor(minutes / 60)

  if (hours < 24) {
    return `${hours} ${hours === 1 ? 'hour' : 'hours'} ago`
  }

  const days = Math.floor(hours / 24)

  if (days === 1) return '1 day ago'
  if (days < 7) return `${days} days ago`

  return new Intl.DateTimeFormat('en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
  }).format(new Date(timestamp))
}

export function mapDashboard(
  response: DashboardResponse
): AnalystDashboardData {
  const username = response.analyst.username

  return {
    displayName: username,
    initials: username.slice(0, 2).toUpperCase(),

    summary: {
      activeAssessments: response.summary.active_assessments,
      totalFindings: response.summary.total_findings,
      criticalHighFindings: response.summary.critical_high_findings,
      testingResults: response.summary.testing_results,
    },

    assessments: response.assessments.map(item => ({
      id: item.id,
      name: item.name,
      stage: assessmentStages[item.status],
      work: item.current_work,
      ends: formatDate(item.end_date),
      updated: relativeTime(item.updated_at, response.generated_at),
      action: assessmentActions[item.status],
    })),

    activity: response.recent_activity.map(item => ({
      id: item.id,
      title: item.title,
      context: `${item.assessment_name} · ${relativeTime(
        item.occurred_at,
        response.generated_at
      )}`,
    })),

    attention: response.attention.map(item => ({
      id: item.id,
      assessmentId: item.assessment_id,
      title: item.title,
      context: item.assessment_name,
      action: attentionActions[item.kind],
    })),

    tools: response.tools.map(item => ({
      name: item.name,
      description: item.description,
      status: toolStatuses[item.state],
    })),

    severity: {
      Critical: response.severity.critical,
      High: response.severity.high,
      Medium: response.severity.medium,
      Low: response.severity.low,
    },
  }
}
