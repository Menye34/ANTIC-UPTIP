import { useEffect, useRef, useState } from 'react'
import AuditLogPage from './AuditLogPage'
import AuditLogDetailsDrawer from './AuditLogDetailsDrawer'
import {
  AuditLogRequestError,
  defaultAuditFilters,
  getAuditEvents,
  getAuditEventDetails,
} from '../services/auditLog'
import type {
  AuditEvent,
  AuditEventDetails,
  AuditFilters,
  AuditLogResponse,
} from '../services/auditLog'

interface Props {
  userId: string
  username: string
  signingOut: boolean
  logoutFailed: boolean
  onSignOut: () => void
  onExpired: () => void
}

export default function AuditLogContainer({
  userId,
  username,
  signingOut,
  logoutFailed,
  onSignOut,
  onExpired,
}: Props) {

  const [filters, setFilters] = useState<AuditFilters>({
    ...defaultAuditFilters,
  })

  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(10)

  const [data, setData] =
    useState<AuditLogResponse | null>(null)

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(false)
  const [retry, setRetry] = useState(0)

  const [selectedEvent, setSelectedEvent] =
    useState<AuditEvent | null>(null)

  const [details, setDetails] =
    useState<AuditEventDetails | null>(null)

  const [detailsLoading, setDetailsLoading] =
    useState(false)

  const [detailsError, setDetailsError] =
    useState(false)

  const [detailsRetry, setDetailsRetry] =
    useState(0)

  const onExpiredRef = useRef(onExpired)
  onExpiredRef.current = onExpired

  const initials = username
    .split(/[\\s._-]+/)
    .filter(Boolean)
    .map(part => part.charAt(0))
    .slice(0, 2)
    .join('')
    .toUpperCase()

  // Retrieve audit events.

  useEffect(() => {
    const controller = new AbortController()

    setLoading(true)
    setError(false)

    async function loadEvents() {
      try {
        if (!userId || !username) {
          throw new Error(
            'Missing authenticated analyst identity'
          )
        }

        const response = await getAuditEvents(
          filters,
          page,
          controller.signal,
          pageSize,
        )

        if (controller.signal.aborted) return

        setData(response)
        if (response.page !== page) {
          setPage(response.page)
        }

      } catch (requestError) {
        if (controller.signal.aborted) return

        setError(true)

        if (
          requestError instanceof AuditLogRequestError
          && requestError.status === 401
        ) {
          onExpiredRef.current()
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false)
        }
      }
    }

    const timer = window.setTimeout(() => {
      void loadEvents()
    }, 250)

    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }

  }, [userId, username, filters, page, pageSize, retry])

  // Retrieve the selected event details.

  useEffect(() => {
    if (!selectedEvent) return

    const controller = new AbortController()

    setDetails(null)
    setDetailsLoading(true)
    setDetailsError(false)

    async function loadDetails(eventId: string) {
      try {
        const response = await getAuditEventDetails(
          eventId,
          controller.signal,
        )

        if (controller.signal.aborted) return

        if (response.id !== eventId) {
          throw new Error('Audit event identity mismatch')
        }

        setDetails(response)

      } catch (requestError) {
        if (controller.signal.aborted) return

        setDetailsError(true)

        if (
          requestError instanceof AuditLogRequestError
          && requestError.status === 401
        ) {
          onExpiredRef.current()
        }
      } finally {
        if (!controller.signal.aborted) {
          setDetailsLoading(false)
        }
      }
    }

    void loadDetails(selectedEvent.id)

    return () => controller.abort()

  }, [userId, selectedEvent, detailsRetry])

  function changeFilters(nextFilters: AuditFilters) {
    setLoading(true)
    setError(false)
    setFilters(nextFilters)
    setPage(1)
  }

  function changePage(nextPage: number) {
    if (
      nextPage < 1
      || nextPage > (data?.total_pages ?? 0)
      || nextPage === page
    ) {
      return
    }

    setLoading(true)
    setError(false)
    setPage(nextPage)
  }

  function openDetails(event: AuditEvent) {
    setDetails(null)
    setDetailsError(false)
    setDetailsLoading(true)
    setSelectedEvent(event)
  }

  function closeDetails() {
    setSelectedEvent(null)
    setDetails(null)
    setDetailsError(false)
    setDetailsLoading(false)
  }

  return (
    <>
      <AuditLogPage
        data={data}
        loading={loading}
        error={error}
        filters={filters}
        displayName={username}
        initials={initials}
        signingOut={signingOut}
        logoutFailed={logoutFailed}
        onSignOut={onSignOut}
        onFiltersChange={changeFilters}
        onPageChange={changePage}
        requestedPageSize={pageSize}
        onPageSizeChange={size => {
          setLoading(true)
          setError(false)
          setPageSize(size)
          setPage(1)
        }}
        onViewDetails={openDetails}
        onRetry={() => {
          setLoading(true)
          setError(false)
          setRetry(value => value + 1)
        }}
      />

      {selectedEvent && (
        <AuditLogDetailsDrawer
          details={details}
          loading={detailsLoading}
          error={detailsError}
          onClose={closeDetails}
          onRetry={() => {
            setDetailsLoading(true)
            setDetailsError(false)
            setDetailsRetry(value => value + 1)
          }}
        />
      )}
    </>
  )
}
