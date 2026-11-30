import { useEffect, useRef, useState } from 'react'
import ReportPreview from './ReportPreview'
import PdfReportPage from './PdfReportPage'
import usePdfReport from './usePdfReport'
import { DocxReportPage } from './DocxReportPage'
import { useDocxReport } from './useDocxReport'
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
  const [pdfArtifact, setPdfArtifact] = useState<Blob | null>(null)
  const pdf = usePdfReport(pdfArtifact)
  const [docxArtifact, setDocxArtifact] =
    useState<Blob | null>(null)
  const docx = useDocxReport(docxArtifact)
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
    setPdfArtifact(null)
    setDocxArtifact(null)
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

        const artifact = await getReportArtifact(
          assessmentId,
          reportId,
          'preview',
          csrfToken,
          controller.signal,
        )

        if (controller.signal.aborted) return

        if (metadata.format === 'PDF') {
          setPdfArtifact(artifact.blob)
        } else if (metadata.format === 'DOCX') {
          setDocxArtifact(artifact.blob)
        } else {
          objectUrl = URL.createObjectURL(artifact.blob)
          setPreviewUrl(objectUrl)
        }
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

      {pdf.error && (
        <p className="report-error" role="alert">
          {pdf.error}
        </p>
      )}

      {pdf.loading && (
        <p role="status">Opening PDF document...</p>
      )}

      {docx.error && (
        <p className="report-error" role="alert">
          {docx.error}
        </p>
      )}

      {docx.loading && (
        <p role="status">Opening DOCX document...</p>
      )}

      <ReportPreview
        key={report.id}
        report={report}
        onBack={onBack}
        onDownload={
          downloading ? undefined : handleDownload
        }
        pages={
          report.format === 'PDF'
            ? Array.from(
                { length: pdf.totalPages },
                (_, index) => ({
                  id: report.id + '-page-' + (index + 1),
                  content: pdf.document ? (
                    <PdfReportPage
                      document={pdf.document}
                      pageNumber={index + 1}
                    />
                  ) : null,
                }),
              )
            : report.format === 'DOCX'
            ? docx.pages.map((page, index) => ({
                id: report.id + '-' + page.id,
                content: (
                  <DocxReportPage
                    page={page}
                    pageNumber={index + 1}
                  />
                ),
              }))
            : previewUrl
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
                        height: '100%',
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
