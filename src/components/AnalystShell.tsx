import { useRef, useState } from 'react'
import information from '../assets/testing/Information.svg'
import bell from '../assets/analyst/NotificationBell.svg'
import shield from '../assets/analyst/ApprovedLinkedNodesShield.svg'
import dashboard from '../assets/analyst/LayoutDashboard.svg'
import scope from '../assets/analyst/ShieldCheck.svg'
import document from '../assets/analyst/FileText.svg'
import testingShield from '../assets/testing/ApprovedLinkedNodesShield.svg'
import './AnalystDashboard.css'
import type { ReactNode } from 'react'

const navigation = [
  ['Dashboard', dashboard], ['Assessments', scope], ['Scope & Targets', scope],
  ['Testing', document], ['Findings', document], ['Report', document], ['Audit Log', document],
]

export default function AnalystShell({ children, displayName, initials, signingOut, onSignOut, sidebar = true, createActive = false, assessmentsListActive = false, assessmentBasePath, scopeOverview, targetsActive = false, testingPath, findingsPath, reportPath, auditLogActive = false }: {
  children: ReactNode
  displayName?: string
  initials?: string
  signingOut: boolean
  onSignOut: () => void
  sidebar?: boolean
  createActive?: boolean
  assessmentsListActive?: boolean
  assessmentBasePath?: string
  scopeOverview?: string
  targetsActive?: boolean
  testingPath?: string
  findingsPath?: string
  reportPath?: string
  auditLogActive?: boolean
}) {
  const assessmentBase = assessmentBasePath
    ?? scopeOverview
    ?? testingPath?.replace(/\/testing$/, '')
    ?? findingsPath?.replace(/\/findings$/, '')
    ?? reportPath?.replace(/\/reports$/, '')
  const [assessmentMenuOpen, setAssessmentMenuOpen] = useState(createActive)
  const [accountOpen, setAccountOpen] = useState(false)
  const [navigationNotice, setNavigationNotice] = useState<string | null>(null)
  const accountButton = useRef<HTMLButtonElement>(null)
  return <div className={sidebar ? "analyst-shell" : "analyst-shell assessment-shell-wide"}>
    {sidebar && <aside className="analyst-sidebar">
      <div className="analyst-logo"><img src={(testingPath || findingsPath || reportPath) ? testingShield : shield} alt="" />UPTIP</div>
      <nav aria-label="Analyst workspace">
        {navigation.map(([label, icon], index) => index === 0
          ? <a href="/analyst/dashboard" aria-current={assessmentsListActive || createActive || assessmentBase || auditLogActive ? undefined : "page"} key={label}><img src={icon} alt="" />{label}</a>
          : index === 6 ? <a
            href="/analyst/audit-log"
            aria-current={auditLogActive ? 'page' : undefined}
            key={label}
          >
            <img src={icon} alt="" />
            {label}
          </a>
          : assessmentBase && index === 2 ? <div className="analyst-assessment-nav" key={label}>
            <details open={Boolean(scopeOverview)}>
              <summary><img src={icon} alt="" />Scope &amp; Targets</summary>
              <a href={assessmentBase + '/scope'} aria-current={scopeOverview && !targetsActive ? 'page' : undefined}>Authorized Scope</a>
              <a href={assessmentBase + '/targets'} aria-current={scopeOverview && targetsActive ? 'page' : undefined}>Assessment Targets</a>
            </details>
          </div>
          : assessmentBase && index === 3 ? <a href={assessmentBase + '/testing'} aria-current={testingPath ? 'page' : undefined} key={label}><img src={icon} alt="" />Testing</a>
          : assessmentBase && index === 4 ? <a href={assessmentBase + '/findings'} aria-current={findingsPath ? 'page' : undefined} key={label}><img src={icon} alt="" />Findings</a>
          : assessmentBase && index === 5 ? <a href={assessmentBase + '/reports'} aria-current={reportPath ? 'page' : undefined} key={label}><img src={icon} alt="" />Report</a>
          : index === 1 ? <div className="analyst-assessment-nav analyst-assessment-list-nav" key={label}>
            <div className={`analyst-assessment-menu-row${
              assessmentsListActive ? ' is-active' : ''
            }`}>
              <a
                href="/analyst/assessments"
                aria-current={assessmentsListActive ? 'page' : undefined}
              >
                <img src={icon} alt="" />
                {label}
              </a>
              <button
                type="button"
                className="analyst-assessment-toggle"
                aria-label={assessmentMenuOpen
                  ? 'Collapse Assessments menu'
                  : 'Expand Assessments menu'}
                aria-expanded={assessmentMenuOpen}
                aria-controls="analyst-assessment-submenu"
                onClick={() => setAssessmentMenuOpen(value => !value)}
              >
                <svg
                  width="16"
                  height="16"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.8"
                  aria-hidden="true"
                >
                  <path d={assessmentMenuOpen
                    ? 'm6 9 6 6 6-6'
                    : 'm9 6 6 6-6 6'} />
                </svg>
              </button>
            </div>
            <div
              id="analyst-assessment-submenu"
              className="analyst-assessment-submenu"
              hidden={!assessmentMenuOpen}
            >
              <a
                href="/analyst/assessments/new"
                aria-current={createActive ? 'page' : undefined}
              >
                Create Assessment
              </a>
            </div>
          </div> : index >= 2 && index <= 5 && !assessmentBase ? (
            <button
              type="button"
              key={label}
              className="analyst-navigation-prerequisite"
              onClick={() => setNavigationNotice(
                `Please create or open an assessment before accessing ${label}.`
              )}
            >
              <img src={icon} alt="" />
              {label}
              {index === 2 && <span aria-hidden="true">›</span>}
            </button>
          ) : <button type="button" key={label} disabled title="Unavailable in this release">
            <img src={icon} alt="" />{(scopeOverview || findingsPath) && label === 'Report' ? 'Reports' : label}{index === 2 && <span aria-hidden="true">›</span>}
          </button>)}
      </nav>
    </aside>}
    <div className="analyst-workspace">
      <header className="analyst-topbar">
        <span>ANTIC / UPTIP</span>
        <div className="analyst-controls">
          <button type="button" disabled aria-label="Notifications unavailable" title="Notifications unavailable"><img src={bell} alt="" /></button>
          <div className="analyst-account" onKeyDown={event => {
            if (event.key === 'Escape' && accountOpen) {
              setAccountOpen(false)
              accountButton.current?.focus()
            }
          }}>
            <button ref={accountButton} type="button" className="analyst-avatar" aria-label="Account"
              aria-expanded={accountOpen} aria-controls="analyst-account-panel" onClick={() => setAccountOpen(!accountOpen)}>
              {initials || 'SA'}
            </button>
            <div className="analyst-account-panel" id="analyst-account-panel" hidden={!accountOpen}>
              {displayName && <strong>{displayName}</strong>}
              <small>Security Analyst</small>
              <button type="button" className="analyst-link" disabled>Account &amp; Security</button>
              <button type="button" onClick={onSignOut} disabled={signingOut}>{signingOut ? 'Signing out…' : 'Sign Out'}</button>
            </div>
          </div>
        </div>
      </header>
      {navigationNotice && (
        <section className="analyst-navigation-notice">
          <img src={information} alt="" />
          <div role="status">
            <h2>Assessment required</h2>
            <p>{navigationNotice}</p>
          </div>
          <button
            type="button"
            aria-label="Dismiss navigation message"
            onClick={() => setNavigationNotice(null)}
          >
            ×
          </button>
        </section>
      )}
      {children}
    </div>
  </div>
}
