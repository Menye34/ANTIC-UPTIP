import { useEffect, useRef } from 'react'
import type { AuditEventDetails } from '../services/auditLog'
import './AuditLog.css'

interface AuditLogDetailsDrawerProps {
  details: AuditEventDetails | null
  loading: boolean
  error: boolean
  onClose: () => void
  onRetry: () => void
}

function DetailField({
  label,
  value,
  fullWidth = false,
}: {
  label: string
  value: string
  fullWidth?: boolean
}) {
  return (
    <div className={
      fullWidth
        ? 'audit-detail-field audit-detail-field-full'
        : 'audit-detail-field'
    }>
      <dt>{label}</dt>
      <dd>{value}</dd>
    </div>
  )
}

function formatTimestamp(value: string) {
  return new Intl.DateTimeFormat('en-GB', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(new Date(value))
}

export default function AuditLogDetailsDrawer({
  details,
  loading,
  error,
  onClose,
  onRetry,
}: AuditLogDetailsDrawerProps) {

  const dialogRef = useRef<HTMLDialogElement>(null)

  useEffect(() => {
    const dialog = dialogRef.current
    const previousFocus = document.activeElement

    if (dialog && !dialog.open) {
      dialog.showModal()
    }

    return () => {
      if (dialog?.open) {
        dialog.close()
      }

      if (
        previousFocus instanceof HTMLElement
        && previousFocus.isConnected
      ) {
        previousFocus.focus()
      }
    }
  }, [])

  return (
    <dialog
      ref={dialogRef}
      className="audit-details-drawer"
      aria-labelledby="audit-details-title"
      onCancel={event => {
        event.preventDefault()
        onClose()
      }}
    >
      <div className="audit-drawer-layout">

        <header className="audit-drawer-header">
          <h2 id="audit-details-title">
            Audit Event Details
          </h2>

          <button
            type="button"
            className="audit-drawer-close"
            aria-label="Close audit event details"
            onClick={onClose}
          >
            <svg
              width="20"
              height="20"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
              aria-hidden="true"
            >
              <path d="m6 6 12 12M18 6 6 18" />
            </svg>
          </button>
        </header>

        <div
          className="audit-drawer-body"
          aria-busy={loading}
        >
          {loading ? (
            <div className="audit-empty" role="status">
              <p>Loading audit event details...</p>
            </div>
          ) : error || !details ? (
            <div className="audit-empty" role="alert">
              <h3>Unable to load event details</h3>
              <p>Please try again.</p>
              <button
                type="button"
                className="analyst-link"
                onClick={onRetry}
              >
                Retry
              </button>
            </div>
          ) : (
            <>
              <section className="audit-drawer-summary">
                <div className="audit-drawer-summary-row">
                  <h3>{details.activity}</h3>

                  <span
                    className="audit-status"
                    data-status={details.status}
                  >
                    {details.status}
                  </span>
                </div>

                <time dateTime={details.occurred_at}>
                  {formatTimestamp(details.occurred_at)}
                </time>
              </section>

              <section className="audit-drawer-section">
                <h3>Event Information</h3>

                <dl className="audit-detail-grid">
                  <DetailField
                    label="Event ID"
                    value={details.id}
                  />

                  <DetailField
                    label="Activity Type"
                    value={details.activity_type}
                  />
                </dl>
              </section>

              <section className="audit-drawer-section">
                <h3>Actor Information</h3>

                <dl className="audit-detail-grid">
                  <DetailField
                    label="Performed By"
                    value={details.performed_by}
                  />

                  <DetailField
                    label="Actor Type"
                    value={details.actor_type}
                  />
                </dl>
              </section>

              <section className="audit-drawer-section">
                <h3>Related Resource</h3>

                <dl className="audit-detail-grid">
                  <DetailField
                    label="Assessment"
                    value={details.assessment_name}
                    fullWidth
                  />

                  {details.resources
                    .filter(resource =>
                      resource.value.trim() !== ''
                    )
                    .map((resource, index) => (
                      <DetailField
                        key={resource.label + index}
                        label={resource.label}
                        value={resource.value}
                      />
                    ))}
                </dl>
              </section>

              <section className="audit-drawer-section">
                <h3>Event Details</h3>

                <div className="audit-event-description">
                  {details.description}
                </div>
              </section>
            </>
          )}
        </div>
      </div>
    </dialog>
  )
}
