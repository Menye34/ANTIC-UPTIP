import { useEffect, useRef, useState } from 'react'
import ReportPage from './ReportPage'
import type {
  GeneratedReport,
  ReportType,
  ReportFormat,
} from './ReportPage'
import {
  listReports,
  generateReport,
  getReportArtifact,
  ReportApiError,
} from './reportApi'

type ReportContainerProps = {
  assessmentId: string
  csrfToken: string
  onExpired: () => void
  onPreview: (reportId: string) => void
}

export default function ReportContainer({
  assessmentId,
  csrfToken,
  onExpired,
  onPreview,
}: ReportContainerProps) {
  const [report, setReport] =
    useState<GeneratedReport>()
  const [loading, setLoading] = useState(true)
  const [generating, setGenerating] = useState(false)
  const [error, setError] = useState('')

  const onExpiredRef = useRef(onExpired)

  useEffect(() => {
    onExpiredRef.current = onExpired
  }, [onExpired])

  const busy = useRef(false)
  const operation = useRef<AbortController | null>(null)

  useEffect(() => {
    const controller = new AbortController()

    setLoading(true)
    setReport(undefined)
    setError('')

    listReports(assessmentId, controller.signal)
      .then(reports => {
        if (!controller.signal.aborted) {
          setReport(reports[0])
        }
      })
      .catch(err => {
        if (controller.signal.aborted) return

        if (err instanceof ReportApiError &&
            err.status === 401) {
          onExpiredRef.current()
        } else {
          setError(
            err instanceof ReportApiError
              ? err.message
              : 'Unable to load reports. Please try again.',
          )
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoading(false)
        }
      })

    return () => {
      controller.abort()
      operation.current?.abort()
    }
  }, [assessmentId])

  function handleError(err: unknown) {
    if (err instanceof ReportApiError &&
        err.status === 401) {
      onExpiredRef.current()
      return
    }

    setError(
      err instanceof ReportApiError
        ? err.message
        : 'The report request could not be completed.',
    )
  }

  async function handleGenerate(
    type: ReportType,
    format: ReportFormat,
  ) {
    if (busy.current || loading) {
      setError(
        'Another report operation is in progress. Please try again.',
      )
      return
    }

    busy.current = true
    setGenerating(true)
    setError('')
    setReport(undefined)

    const controller = new AbortController()
    operation.current = controller

    try {
      const generated = await generateReport(
        assessmentId,
        type,
        format,
        csrfToken,
        controller.signal,
      )

      if (!controller.signal.aborted) {
        if (
          generated.type !== type ||
          generated.format !== format
        ) {
          setError(
            'The generated report does not match the selected type or format.',
          )
          return
        }

        setReport(generated)
      }
    } catch (err) {
      if (!controller.signal.aborted) {
        handleError(err)
      }
    } finally {
      busy.current = false
      if (!controller.signal.aborted) {
        setGenerating(false)
      }
    }
  }

  async function handleDownload(
    selected: GeneratedReport,
  ) {
    if (busy.current) return

    busy.current = true
    setError('')

    const controller = new AbortController()
    operation.current = controller

    try {
      const artifact = await getReportArtifact(
        assessmentId,
        selected.id,
        'download',
        csrfToken,
        controller.signal,
      )

      if (controller.signal.aborted) return

      const url = URL.createObjectURL(artifact.blob)
      const link = document.createElement('a')

      link.href = url
      link.download = artifact.filename

      document.body.appendChild(link)
      link.click()
      link.remove()

      window.setTimeout(
        () => URL.revokeObjectURL(url),
        1000,
      )
    } catch (err) {
      if (!controller.signal.aborted) {
        handleError(err)
      }
    } finally {
      busy.current = false
    }
  }

  if (loading) {
    return (
      <section className="analyst-card">
        <p role="status">Loading reports…</p>
      </section>
    )
  }

  return (
    <ReportPage
      report={report}
      generating={generating}
      generationError={error}
      onGenerate={handleGenerate}
      onDownload={handleDownload}
      onPreview={
        report?.format === 'DOCX'
          ? undefined
          : selected => onPreview(selected.id)
      }
    />
  )
}
