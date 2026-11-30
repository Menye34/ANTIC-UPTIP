import type { Recommendation } from '../services/testing'

export function testMode(item: Recommendation) {
  switch (item.proposed_test?.profile_id) {
    case 'zap-http-passive': return 'Passive analysis'
    case 'nmap-dns-identification': return 'Metadata query'
    case 'nikto-http-server': return 'Active checks'
    default: return item.suggested_tool === 'Nikto' ? 'Active checks' : 'Review required'
  }
}
export function recommendationStatus(item: Recommendation) {
  return item.decision === 'Reviewed' ? item.review_outcome ?? 'Reviewed' : item.decision ?? 'Pending Review'
}
export function groupRecommendations(items: Recommendation[]) {
  const groups = new Map<string, Recommendation[]>()
  for (const item of items) {
    const key = JSON.stringify([item.target_id, item.target, item.service, item.port])
    groups.set(key, [...groups.get(key) ?? [], item])
  }
  return [...groups.values()]
}
