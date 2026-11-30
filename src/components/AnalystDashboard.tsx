import AnalystShell from './AnalystShell'
import available from '../assets/analyst/Available.svg'
import disabled from '../assets/analyst/Disabled.svg'
import connectionProblem from '../assets/analyst/ConnectionProblem.svg'

const severities = ['Critical', 'High', 'Medium', 'Low'] as const

export interface AnalystDashboardData {
  displayName?: string
  initials?: string
  assessments: { id: string; name: string; stage: string; work: string; ends: string; updated: string; action: string }[]
  summary: { activeAssessments: number; totalFindings: number; criticalHighFindings: number; testingResults: number }
  activity: { id: string; title: string; context: string }[]
  attention: { id: string; assessmentId: string; title: string; context: string; action: string }[]
  tools: { name: string; description: string; status: 'Available' | 'Disabled' | 'Connection problem' | 'Status unknown' }[]
  severity: Record<(typeof severities)[number], number>
}

export type AnalystDashboardState =
  | { status: 'loading' | 'unavailable' }
  | { status: 'ready'; data: AnalystDashboardData }

const toolStatusIcons = {
  Available: available,
  Disabled: disabled,
  'Connection problem': connectionProblem,
  'Status unknown': undefined,
}

function UnavailableAction({ children }: { children: string }) {
  return <button type="button" className="analyst-link" disabled title="Unavailable in this release">{children}</button>
}

function AssessmentAction({ assessmentId, action }: {
  assessmentId: string
  action: string
}) {
  if (!assessmentId || !assessmentId.trim()) {
    return <UnavailableAction>{action}</UnavailableAction>
  }

  const base = '/analyst/assessments/' + encodeURIComponent(assessmentId)
  let destination: string

  switch (action) {
    case 'Continue Setup':
      destination = base + '/scope'
      break
    case 'Open Assessment':
      destination = base
      break
    case 'Continue Testing':
      destination = base + '/testing'
      break
    case 'View Findings':
      destination = base + '/findings'
      break
    default:
      return <UnavailableAction>{action}</UnavailableAction>
  }

  return <a className="analyst-link" href={destination}>{action}</a>
}

function CreateAssessment({ prominent = false }: { prominent?: boolean }) {
  return <a className="analyst-create" href="/analyst/assessments/new">
    {prominent ? '+ Create Assessment' : 'Create Assessment'}
  </a>
}

function Tools({ tools }: { tools: AnalystDashboardData['tools'] }) {
  return <section className="analyst-card">
    <h2>Available tools</h2>
    {tools.length ? tools.map(tool => <div className="analyst-tool" key={tool.name}>
      <div>{tool.name}<small>{tool.description}</small></div>
      <span className="analyst-tool-status" data-status={tool.status}>{toolStatusIcons[tool.status] && <img src={toolStatusIcons[tool.status]} alt="" />}{tool.status}</span>
    </div>) : <p>Tool status unavailable.</p>}

  </section>
}

function Activity({ activity }: { activity: AnalystDashboardData['activity'] }) {
  return <section className="analyst-card">
    <h2>Recent Activity</h2>
    {activity.length ? <ul className="analyst-activity">{activity.map(item => <li key={item.id}>
      <span>{item.title}</span><small>{item.context}</small>
    </li>)}</ul> : <p>No activity yet</p>}
    <a
      className="analyst-link"
      href="/analyst/audit-log"
    >
      View Audit Log
    </a>
  </section>
}

function DashboardContent({ data }: { data: AnalystDashboardData }) {
  const metrics = [
    ['Active Assessments', data.summary.activeAssessments, 'In testing or findings available'],
    ['Total Findings', data.summary.totalFindings, 'Consolidated security findings'],
    ['Critical & High Findings', data.summary.criticalHighFindings, 'By severity'],
    ['Testing Results', data.summary.testingResults, 'Observations across active assessments'],
  ] as const
  const maximum = Math.max(1, ...severities.map(severity => data.severity[severity]))
  return <>
    <div className="analyst-metrics">{metrics.map(([label, value, description]) =>
      <section className="analyst-card" key={label}><h2>{label}</h2><strong>{value}</strong><small>{description}</small></section>
    )}</div>
    <div className="analyst-populated-grid">
        <section className="analyst-card analyst-assessments">
          <h2>My Assessments</h2>
          {data.assessments.length ? <>
          <div className="analyst-table-scroll" tabIndex={0} aria-label="My Assessments table">
            <table>
              <thead><tr>{['Assessment', 'Stage', 'Current work', 'Ends', 'Updated', 'Action'].map(label => <th key={label} scope="col">{label}</th>)}</tr></thead>
              <tbody>{data.assessments.map(row => <tr key={row.id}>
                <th scope="row">{row.name}</th><td><span className="analyst-stage" data-stage={row.stage}>{row.stage}</span></td>
                <td>{row.work}</td><td>{row.ends}</td><td>{row.updated}</td><td><AssessmentAction assessmentId={row.id} action={row.action} /></td>
              </tr>)}</tbody>
            </table>
          </div>
          <a className="analyst-link" href="/analyst/assessments">
            View all assessments
          </a>
          </> : <div className="analyst-empty">
            <h3>No assessments yet</h3>
            <p>Create an assessment to define the authorized scope and begin security testing.</p>
            <CreateAssessment />
          </div>}
        </section>
        <section className="analyst-card">
          <h2>Needs your attention</h2>
          {data.attention.length ? <ul className="analyst-attention">{data.attention.map(item => <li key={item.id}>
            <p>{item.title}</p><div><small>{item.context}</small><AssessmentAction assessmentId={item.assessmentId} action={item.action} /></div>
          </li>)}</ul> : <p>No items need attention.</p>}
        </section>
        <Activity activity={data.activity} />
        <Tools tools={data.tools} />
        <section className="analyst-card">
          <h2>Findings by Severity</h2>
          <small>Consolidated findings</small>
          <ul className="analyst-severity">{severities.map(severity => <li key={severity} data-severity={severity}>
            <span>{severity}</span><span className="analyst-bar" aria-hidden="true"><i style={{ width: `${data.severity[severity] / maximum * 100}%` }} /></span>
            <span>{data.severity[severity]}</span>
          </li>)}</ul>
          <UnavailableAction>View Findings</UnavailableAction>
        </section>
    </div>
  </>
}

export default function AnalystDashboard({ state, signingOut, logoutFailed, onSignOut }: {
  state: AnalystDashboardState
  signingOut: boolean
  logoutFailed: boolean
  onSignOut: () => void
}) {
  const data = state.status === 'ready' ? state.data : undefined
  const populated = Boolean(data?.assessments.length)
  const name = data?.displayName ? `, ${data.displayName}` : ''

  return <AnalystShell displayName={data?.displayName} initials={data?.initials} signingOut={signingOut} onSignOut={onSignOut}>
      <main className="analyst-content">
        <nav aria-label="Breadcrumb"><span aria-current="page">Dashboard</span></nav>
        <div className="analyst-heading">
          <div><h1>Dashboard</h1><p>{data ? (populated
            ? `Welcome back${name}. Here is where your assessments stand.`
            : `Welcome${name}. Create your first assessment to get started.`)
            : 'Security Analyst workspace'}</p></div>
          <CreateAssessment prominent />
        </div>
        {logoutFailed && <p role="alert">Unable to sign out. Please try again.</p>}
        {state.status === 'loading' && <section className="analyst-card" role="status">Loading dashboard data…</section>}
        {state.status === 'unavailable' && <section className="analyst-card" role="alert">
          <h2>Dashboard data unavailable</h2><p>Assessment activity could not be verified.</p>
        </section>}
        {data && <DashboardContent data={data} />}
      </main>
  </AnalystShell>
}
