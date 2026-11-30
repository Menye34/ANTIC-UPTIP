import type { DashboardResponse } from '../services/dashboard'

export function dashboardReply(username: string) {
  const data: DashboardResponse = {
    analyst: { username },
    summary: {
      active_assessments: 0,
      total_findings: 0,
      critical_high_findings: 0,
      testing_results: 0,
    },
    assessments: [],
    severity: {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    },
    tools: [],
    recent_activity: [],
    attention: [],
    generated_at: '2026-11-25T12:00:00Z',
  }

  return {
    ok: true,
    status: 200,
    json: async () => data,
  }
}
