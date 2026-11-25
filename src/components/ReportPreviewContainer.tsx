import { useEffect, useRef, useState } from 'react'
import ReportPreview from './ReportPreview'
import type { GeneratedReport } from './ReportPage'
import {
  getReport,
  getReportArtifact,
  ReportApiError,
} from './reportApi'

type ReportPreviewContainerProps = {
  assessmentId: string
  reportId: string
  csrfToken: string
  onExpired: () => void
  onBack: () => void
}

export default function ReportPreviewContainer({
  assessmentId,
  reportId,
  csrfToken,
  onExpired,
  onBack,
}: ReportPreviewContainerProps) {
  const [report, setReport] =
    useState<GeneratedReport>()
  const [previewUrl, setPreviewUrl] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [downloading, setDownloading] = useState(false)

  const downloadRequest =
    useRef<AbortController | null>(null)

  const expiredHandler = useRef(onExpired)

  useEffect(() => {
    expiredHandler.current = onExpired
  }, [onExpired])

  useEffect(() => {
    const controller = new AbortController()
    let objectUrl = ''

    setLoading(true)
    setReport(undefined)
    setPreviewUrl('')
    setError('')

    async function loadPreview() {
      try {
        const metadata = await getReport(
          assessmentId,
          reportId,
          controller.signal,
        )

        if (controller.signal.aborted) return

        setReport(metadata)

        if (metadata.format === 'DOCX') {
          setError(
            'DOCX preview is unavailable. Download the report to view it.',
          )
          return
        }

        const artifact = await getReportArtifact(
          assessmentId,
          reportId,
          'preview',
          csrfToken,
          controller.signal,
        )

        if (controller.signal.aborted) return

        objectUrl = URL.createObjectURL(artifact.blob)
        setPreviewUrl(objectUrl)
      } catch (err) {
        if (controller.signal.aborted) return

        if (
          err instanceof ReportApiError &&
          err.status === 401
        ) {
          expiredHandler.current()
        } else {
          setError(
            err instanceof ReportApiError
              ? err.message
              : 'Unable to load the report preview.',
          )
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false)
        }
      }
    }

    void loadPreview()

    return () => {
      controller.abort()
      downloadRequest.current?.abort()

      if (objectUrl) {
        URL.revokeObjectURL(objectUrl)
      }
    }
  }, [assessmentId, reportId, csrfToken])

  async function handleDownload(
    selected: GeneratedReport,
  ) {
    if (downloadRequest.current) return

    const controller = new AbortController()
    downloadRequest.current = controller
    setDownloading(true)
    setError('')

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
      if (controller.signal.aborted) return

      if (
        err instanceof ReportApiError &&
        err.status === 401
      ) {
        expiredHandler.current()
      } else {
        setError(
          err instanceof ReportApiError
            ? err.message
            : 'Unable to download the report.',
        )
      }
    } finally {
      downloadRequest.current = null

      if (!controller.signal.aborted) {
        setDownloading(false)
      }
    }
  }

  if (loading) {
    return (
      <section className="analyst-card">
        <p role="status">Loading report preview…</p>
      </section>
    )
  }

  if (!report) {
    return (
      <section className="analyst-card">
        <p role="alert">
          {error || 'Report not found.'}
        </p>

        <button
          type="button"
          className="report-secondary-button"
          onClick={onBack}
        >
          Back to Reports
        </button>
      </section>
    )
  }

  return (
    <>
      {error && (
        <p className="report-error" role="alert">
          {error}
        </p>
      )}

      <ReportPreview
        key={report.id}
        report={report}
        onBack={onBack}
        onDownload={
          downloading ? undefined : handleDownload
        }
        pages={
          previewUrl
            ? [
                {
                  id: report.id,
                  content: (
                    <iframe
                      title="Generated report preview"
                      src={previewUrl}
                      sandbox=""
                      referrerPolicy="no-referrer"
                      style={{
                        width: '100%',
                        height: '900px',
                        border: 0,
                      }}
                    />
                  ),
                },
              ]
            : []
        }
      />
    </>
  )
}
