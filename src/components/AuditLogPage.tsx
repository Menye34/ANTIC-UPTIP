import AnalystShell from './AnalystShell'
import { defaultAuditFilters } from '../services/auditLog'
import type {
  AuditEvent,
  AuditFilters,
  AuditLogResponse,
} from '../services/auditLog'
import './AuditLog.css'

interface AuditLogPageProps {
  data: AuditLogResponse | null
  loading: boolean
  error: boolean
  filters: AuditFilters
  displayName?: string
  initials?: string
  signingOut: boolean
  logoutFailed: boolean
  onSignOut: () => void
  onFiltersChange: (filters: AuditFilters) => void
  onPageChange: (page: number) => void
  requestedPageSize: number
  onPageSizeChange: (size: number) => void
  onViewDetails: (event: AuditEvent) => void
  onRetry: () => void
}

function formatDate(value: string) {
  return new Intl.DateTimeFormat('en-GB', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  }).format(new Date(value))
}

function formatTime(value: string) {
  return new Intl.DateTimeFormat('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).format(new Date(value))
}

export default function AuditLogPage({
  data,
  loading,
  error,
  filters,
  displayName,
  initials,
  signingOut,
  logoutFailed,
  onSignOut,
  onFiltersChange,
  onPageChange,
  requestedPageSize,
  onPageSizeChange,
  onViewDetails,
  onRetry,
}: AuditLogPageProps) {

  const filtered = Object.values(filters).some(
    value => value.trim() !== ''
  )

  const events = data?.events ?? []
  const page = data?.page ?? 1
  const total = data?.total ?? 0
  const totalPages = data?.total_pages ?? 0
  const pageSize = data?.page_size ?? 10

  function updateFilter(
    key: keyof AuditFilters,
    value: string,
  ) {
    onFiltersChange({
      ...filters,
      [key]: value,
    })
  }

  return (
    <AnalystShell
      displayName={displayName}
      initials={initials}
      signingOut={signingOut}
      onSignOut={onSignOut}
      auditLogActive
    >
      <main className="analyst-content audit-log-page">
        {logoutFailed && (
          <p role="alert">
            Unable to sign out. Please try again.
          </p>
        )}

        <nav aria-label="Breadcrumb">
          Audit Log
        </nav>

        <header className="audit-page-header">
          <h1>Audit Log</h1>
          <p>
            Track assessment activities, security
            decisions, and system events.
          </p>
        </header>

        <section
          className="audit-filters"
          aria-label="Audit event filters"
        >
          <div className="audit-search-row">

            <div className="audit-search">
              <svg
                width="18"
                height="18"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.8"
                aria-hidden="true"
              >
                <circle cx="11" cy="11" r="7" />
                <path d="m16 16 4 4" />
              </svg>

              <input
                type="text"
                aria-label="Search audit events"
                placeholder="Search audit events..."
                value={filters.search}
                onChange={event =>
                  updateFilter(
                    'search',
                    event.target.value,
                  )
                }
              />
            </div>

            <button
              type="button"
              className="audit-clear-filters"
              onClick={() =>
                onFiltersChange({
                  ...defaultAuditFilters,
                })
              }
            >
              Clear Filters
            </button>
          </div>

          <div className="audit-filter-grid">

            <label>
              Assessment
              <select
                value={filters.assessment_id}
                onChange={event =>
                  updateFilter(
                    'assessment_id',
                    event.target.value,
                  )
                }
              >
                <option value="">
                  All Assessments
                </option>
                {data?.filters.assessments.map(item =>
                  <option
                    key={item.id}
                    value={item.id}
                  >
                    {item.name}
                  </option>
                )}
              </select>
            </label>

            <label>
              Activity Type
              <select
                value={filters.activity_type}
                onChange={event =>
                  updateFilter(
                    'activity_type',
                    event.target.value,
                  )
                }
              >
                <option value="">
                  All Activities
                </option>
                {data?.filters.activity_types.map(item =>
                  <option key={item} value={item}>
                    {item}
                  </option>
                )}
              </select>
            </label>

            <label>
              Date Range
              <select
                value={filters.date_range}
                onChange={event =>
                  updateFilter(
                    'date_range',
                    event.target.value,
                  )
                }
              >
                <option value="">All Dates</option>
                <option value="today">Today</option>
                <option value="7_days">
                  Last 7 Days
                </option>
                <option value="30_days">
                  Last 30 Days
                </option>
                <option value="90_days">
                  Last 90 Days
                </option>
              </select>
            </label>

            <label>
              Status
              <select
                value={filters.status}
                onChange={event =>
                  updateFilter(
                    'status',
                    event.target.value,
                  )
                }
              >
                <option value="">
                  All Statuses
                </option>
                {data?.filters.statuses.map(item =>
                  <option key={item} value={item}>
                    {item}
                  </option>
                )}
              </select>
            </label>

          </div>
        </section>

        <section
          className="analyst-card audit-events-card"
          aria-busy={loading}
        >
          <h2>Audit Events</h2>

          {loading ? (
            <div className="audit-empty" role="status">
              <p>Loading audit events...</p>
            </div>
          ) : error || !data ? (
            <div className="audit-empty" role="alert">
              <h3>Unable to load audit events</h3>
              <p>Please try again.</p>
              <button
                type="button"
                className="analyst-link"
                onClick={onRetry}
              >
                Retry
              </button>
            </div>
          ) : events.length === 0 ? (
            <>
              <div className="audit-empty">
                <svg
                  width="48"
                  height="48"
                  viewBox="0 0 48 48"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.5"
                  aria-hidden="true"
                >
                  <path d="M24 4 44 24 24 44 4 24Z" />
                  <path d="M24 15v11" />
                  <circle cx="24" cy="32" r="1" />
                </svg>

                <h3>
                  {filtered
                    ? 'No matching audit events'
                    : 'No audit activity yet'}
                </h3>

                <p>
                  {filtered
                    ? 'Try adjusting your search or filters.'
                    : 'Assessment actions, security decisions, and system events will appear here as activity occurs.'}
                </p>
              </div>

              <footer className="audit-table-footer">
                There are no audit events to display.
              </footer>
            </>
          ) : (
            <>
              <div className="audit-table-scroll">
                <table className="audit-table">
                  <thead>
                    <tr>
                      {[
                        'Timestamp',
                        'Activity',
                        'Assessment',
                        'Performed By',
                        'Status',
                        'Action',
                      ].map(label =>
                        <th key={label} scope="col">
                          {label}
                        </th>
                      )}
                    </tr>
                  </thead>

                  <tbody>
                    {events.map(event =>
                      <tr key={event.id}>
                        <td className="audit-timestamp">
                          <span>
                            {formatDate(event.occurred_at)}
                          </span>
                          <small>
                            {formatTime(event.occurred_at)}
                          </small>
                        </td>

                        <td>{event.activity}</td>
                        <td>{event.assessment_name}</td>
                        <td>{event.performed_by}</td>

                        <td>
                          <span
                            className="audit-status"
                            data-status={event.status}
                          >
                            {event.status}
                          </span>
                        </td>

                        <td>
                          <button
                            type="button"
                            className="analyst-link"
                            onClick={() =>
                              onViewDetails(event)
                            }
                          >
                            View Details
                          </button>
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              <footer className="audit-table-footer">
                <span>
                  Showing {(page - 1) * pageSize + 1}
                  –{Math.min(page * pageSize, total)}
                  {' of '}{total} events
                </span>

                <div className="audit-footer-controls">
                  <label className="audit-page-size">
                    Rows per page:
                    <select
                      value={requestedPageSize}
                      onChange={event =>
                        onPageSizeChange(Number(event.target.value))
                      }
                    >
                      <option value={10}>10</option>
                      <option value={25}>25</option>
                      <option value={50}>50</option>
                    </select>
                  </label>

                <nav
                  className="audit-pagination"
                  aria-label="Audit event pagination"
                >
                  <button
                    type="button"
                    disabled={page <= 1}
                    onClick={() => onPageChange(page - 1)}
                  >
                    Previous
                  </button>

                  {Array.from(new Set([
                    1,
                    page - 1,
                    page,
                    page + 1,
                    totalPages,
                  ]))
                    .filter(number =>
                      number >= 1 && number <= totalPages
                    )
                    .sort((left, right) => left - right)
                    .map((number, index, numbers) =>
                      <span
                        className="audit-page-item"
                        key={number}
                      >
                        {index > 0 &&
                          number - numbers[index - 1] > 1 && (
                            <span className="audit-page-gap">
                              ...
                            </span>
                          )}
                        <button
                          type="button"
                          aria-label={`Page ${number}`}
                          aria-current={
                            number === page ? 'page' : undefined
                          }
                          onClick={() => onPageChange(number)}
                        >
                          {number}
                        </button>
                      </span>
                    )}

                  <button
                    type="button"
                    disabled={page >= totalPages}
                    onClick={() => onPageChange(page + 1)}
                  >
                    Next
                  </button>
                </nav>
                </div>
              </footer>
            </>
          )}
        </section>
      </main>
    </AnalystShell>
  )
}
