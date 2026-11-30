import { useState } from 'react'
import type { AssessmentListItem } from '../services/assessments'
import './AssessmentsList.css'

export type AssessmentsListState =
  | { kind: 'loading' }
  | { kind: 'unavailable' }
  | { kind: 'ready'; assessments: AssessmentListItem[] }

type Props = {
  state: AssessmentsListState
  onRetry: () => void
}

const stages = {
  Draft: 'Draft',
  Ready: 'Ready',
  Testing: 'Testing',
  'Finding Review': 'Findings Available',
} as const

const actions = {
  Draft: { label: 'Continue Setup', suffix: '/scope' },
  Ready: { label: 'Open Assessment', suffix: '' },
  Testing: { label: 'Continue Testing', suffix: '/testing' },
  'Finding Review': { label: 'View Findings', suffix: '/findings' },
} as const

const PAGE_SIZE = 10

type Period = 'all' | '7' | '30' | '90' | 'year'

function filterAssessments(
  assessments: AssessmentListItem[],
  search: string,
  stage: string,
  period: Period,
) {
  const query = search.trim().toLowerCase()
  const now = new Date()
  const cutoff = new Date(now)

  if (period === 'year') {
    cutoff.setMonth(0, 1)
    cutoff.setHours(0, 0, 0, 0)
  } else if (period !== 'all') {
    cutoff.setDate(cutoff.getDate() - Number(period))
  }

  return assessments.filter(item => {
    const matchesSearch =
      !query ||
      item.name.toLowerCase().includes(query) ||
      item.reference.toLowerCase().includes(query)

    const matchesStage =
      stage === 'all' || item.status === stage

    const updated = new Date(item.updated_at)

    const matchesPeriod =
      period === 'all' ||
      (updated >= cutoff && updated <= now)

    return matchesSearch && matchesStage && matchesPeriod
  })
}

function CreateAssessment() {
  return (
    <a
      className="assessments-create"
      href="/analyst/assessments/new"
    >
      <span aria-hidden="true">+</span>
      Create Assessment
    </a>
  )
}

function formatDate(value: string | null, dateOnly = false) {
  if (!value) return '—'

  const date = new Date(value)

  if (Number.isNaN(date.getTime())) return '—'

  return date.toLocaleDateString('en-GB', {
    day: 'numeric',
    month: 'short',
    ...(date.getUTCFullYear() !== new Date().getFullYear()
      ? { year: 'numeric' as const }
      : {}),
    ...(dateOnly ? { timeZone: 'UTC' } : {}),
  })
}

function formatUpdated(value: string) {
  const date = new Date(value)
  const now = new Date()

  if (Number.isNaN(date.getTime())) return '—'

  const elapsed = now.getTime() - date.getTime()

  if (elapsed < 0) return formatDate(value)

  const minutes = Math.floor(elapsed / 60000)
  const hours = Math.floor(elapsed / 3600000)

  const today = new Date(
    now.getFullYear(), now.getMonth(), now.getDate(),
  )

  const updatedDay = new Date(
    date.getFullYear(), date.getMonth(), date.getDate(),
  )

  const days = Math.round(
    (today.getTime() - updatedDay.getTime()) / 86400000,
  )

  if (minutes < 1) return 'Just now'
  if (minutes < 60) return `${minutes} min ago`
  if (days === 0) return `${hours}h ago`
  if (days === 1) return 'Yesterday'
  if (days < 7) return `${days} days ago`

  return formatDate(value)
}

function AssessmentSummaryCards({
  assessments,
}: {
  assessments: AssessmentListItem[]
}) {
  const cards = [
    {
      label: 'Total Assessments',
      value: assessments.length,
      description: 'All accessible assessments',
    },
    {
      label: 'Active',
      value: assessments.filter(item =>
        item.status === 'Testing' ||
        item.status === 'Finding Review'
      ).length,
      description: 'In testing or findings available',
    },
    {
      label: 'Draft',
      value: assessments.filter(item =>
        item.status === 'Draft'
      ).length,
      description: 'Setup not finished',
    },
    {
      label: 'Completed',
      value: 0,
      description: 'Report finalized or closed',
    },
  ]

  return (
    <section
      className="assessments-summary"
      aria-label="Assessment summary"
    >
      {cards.map(card => (
        <article className="analyst-card assessments-metric"
          key={card.label}>
          <h2>{card.label}</h2>
          <strong>{card.value}</strong>
          <p>{card.description}</p>
        </article>
      ))}
    </section>
  )
}

function AssessmentTable({
  assessments,
}: {
  assessments: AssessmentListItem[]
}) {
  return (
    <div className="assessments-table-wrapper">
      <table className="assessments-table">
        <thead>
          <tr>
            <th scope="col">Assessment</th>
            <th scope="col">Stage</th>
            <th scope="col">Lead analyst</th>
            <th scope="col">Ends</th>
            <th scope="col">Updated</th>
            <th scope="col">Action</th>
          </tr>
        </thead>
        <tbody>
          {assessments.map(item => {
            const action = actions[item.status]
            const destination =
              '/analyst/assessments/' +
              encodeURIComponent(item.id)

            return (
              <tr key={item.id}>
                <td>
                  <strong>{item.name}</strong>
                  <span className="assessments-reference">
                    {item.reference}
                  </span>
                </td>
                <td>
                  <span
                    className={
                      'assessments-stage assessments-stage-' +
                      item.status.toLowerCase().replaceAll(' ', '-')
                    }
                  >
                    {stages[item.status] ?? item.status}
                  </span>
                </td>
                <td>{item.lead_analyst}</td>
                <td>{formatDate(item.end_date, true)}</td>
                <td>
                  <time
                    dateTime={item.updated_at}
                    title={new Date(item.updated_at).toLocaleString('en-GB')}
                  >
                    {formatUpdated(item.updated_at)}
                  </time>
                </td>
                <td>
                  {action && item.id ? (
                    <a className="analyst-link"
                      href={destination + action.suffix}>
                      {action.label}
                    </a>
                  ) : (
                    <span>Unavailable</span>
                  )}
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

export default function AssessmentsList({
  state,
  onRetry,
}: Props) {
  const [search, setSearch] = useState('')
  const [stage, setStage] = useState('all')
  const [period, setPeriod] = useState<Period>('all')
  const [page, setPage] = useState(1)

  const filteredAssessments = state.kind === 'ready'
    ? filterAssessments(
        state.assessments,
        search,
        stage,
        period,
      )
    : []

  const pageCount = Math.max(
    1, Math.ceil(filteredAssessments.length / PAGE_SIZE)
  )

  const currentPage = Math.min(page, pageCount)
  const startIndex = (currentPage - 1) * PAGE_SIZE

  const visibleAssessments = filteredAssessments.slice(
    startIndex,
    startIndex + PAGE_SIZE,
  )

  const pageNumbers = Array.from(
    { length: pageCount },
    (_, index) => index + 1,
  ).filter(number =>
    number === 1 ||
    number === pageCount ||
    Math.abs(number - currentPage) <= 1
  )

  return (
    <div className="assessments-page">
      <header className="assessments-header">
        <div>
          <p className="assessments-breadcrumb">Assessments</p>
          <h1>Assessments</h1>
          <p>
            View, search and open your accessible assessments.
          </p>
        </div>
        <CreateAssessment />
      </header>

      {state.kind === 'loading' && (
        <section className="analyst-card assessments-feedback"
          role="status">
          Loading assessments…
        </section>
      )}

      {state.kind === 'unavailable' && (
        <section className="analyst-card assessments-feedback">
          <p role="alert">Unable to load assessments.</p>
          <button type="button" onClick={onRetry}>
            Try Again
          </button>
        </section>
      )}

      {state.kind === 'ready' && (
        <>
          <AssessmentSummaryCards
            assessments={state.assessments}
          />

          <section className="analyst-card assessments-list">
            <header className="assessments-list-header">
              <h2>
                {state.assessments.length
                  ? 'All Assessments'
                  : 'My Assessments'}
              </h2>
              {state.assessments.length > 0 && (
                <p>
                  Open an assessment to continue where you left off.
                  Assessments are listed from most recently updated.
                </p>
              )}
            </header>

            {state.assessments.length > 0 ? (
              <>
                <div className="assessments-filters">
                  <div className="assessments-search">
                    <input
                      type="search"
                      aria-label="Search assessments"
                      placeholder="Search by assessment name or reference"
                      value={search}
                      onChange={event => {
                        setSearch(event.target.value)
                        setPage(1)
                      }}
                    />
                    <svg
                      width="18"
                      height="18"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="1.5"
                      aria-hidden="true"
                    >
                      <circle cx="10.5" cy="10.5" r="6.5" />
                      <path d="m16 16 4 4" />
                    </svg>
                  </div>

                  <select
                    aria-label="Stage"
                    value={stage}
                    onChange={event => {
                      setStage(event.target.value)
                      setPage(1)
                    }}
                  >
                    <option value="all">Stage</option>
                    {Object.entries(stages).map(([value, label]) => (
                      <option key={value} value={value}>
                        {label}
                      </option>
                    ))}
                  </select>

                  <select
                    aria-label="Period"
                    value={period}
                    onChange={event => {
                      setPeriod(event.target.value as Period)
                      setPage(1)
                    }}
                  >
                    <option value="all">Period</option>
                    <option value="7">Last 7 Days</option>
                    <option value="30">Last 30 Days</option>
                    <option value="90">Last 90 Days</option>
                    <option value="year">This Year</option>
                  </select>
                </div>

                {filteredAssessments.length > 0 ? (
                  <AssessmentTable
                    assessments={visibleAssessments}
                  />
                ) : (
                  <div className="assessments-no-results"
                    role="status">
                    <h3>No matching assessments</h3>
                    <p>Try changing your search or filters.</p>
                  </div>
                )}

                <footer className="assessments-list-footer">
                  <span aria-live="polite">
                    Showing {filteredAssessments.length
                      ? `${startIndex + 1}–${startIndex + visibleAssessments.length}`
                      : '0'} of{' '}
                    {state.assessments.length} assessments
                  </span>

                  {pageCount > 1 && (
                    <nav
                      className="assessments-pagination"
                      aria-label="Assessment pagination"
                    >
                      <button
                        type="button"
                        disabled={currentPage === 1}
                        onClick={() => setPage(currentPage - 1)}
                      >
                        Previous
                      </button>

                      {pageNumbers.map((number, index) => (
                        <span
                          className="assessments-pagination-item"
                          key={number}
                        >
                          {index > 0 &&
                            number - pageNumbers[index - 1] > 1 && (
                              <span aria-hidden="true">…</span>
                            )}
                          <button
                            type="button"
                            aria-label={`Page ${number}`}
                            aria-current={
                              currentPage === number ? 'page' : undefined
                            }
                            onClick={() => setPage(number)}
                          >
                            {number}
                          </button>
                        </span>
                      ))}

                      <button
                        type="button"
                        disabled={currentPage === pageCount}
                        onClick={() => setPage(currentPage + 1)}
                      >
                        Next
                      </button>
                    </nav>
                  )}
                </footer>
              </>
            ) : (
              <div className="assessments-empty">
                <h3>No assessments yet</h3>
                <p>
                  Create an assessment to define the authorized
                  scope and begin security testing.
                </p>
                <CreateAssessment />
              </div>
            )}
          </section>
        </>
      )}
    </div>
  )
}
