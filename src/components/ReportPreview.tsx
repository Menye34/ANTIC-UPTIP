import { useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import type { GeneratedReport } from './ReportPage'
import './ReportPage.css'
import './ReportPreview.css'

export type ReportPreviewPage = {
  id: string
  content: ReactNode
}

type ReportPreviewProps = {
  report: GeneratedReport
  pages: ReportPreviewPage[]
  onBack: () => void
  onDownload?: (report: GeneratedReport) => void
}

export default function ReportPreview({
  report,
  pages,
  onBack,
  onDownload,
}: ReportPreviewProps) {
  const [pageIndex, setPageIndex] = useState(0)
  const totalPages = pages.length
  const currentIndex = Math.min(
    pageIndex,
    Math.max(0, totalPages - 1)
  )
  const currentPage = pages[currentIndex]
  const viewerRef = useRef<HTMLElement>(null)

  useEffect(() => {
    if (viewerRef.current) {
      viewerRef.current.scrollTop = 0
      viewerRef.current.scrollLeft = 0
    }
  }, [currentIndex, report.id])

  return (
    <div className="report-preview">
      <header className="report-preview-heading">
        <button
          type="button"
          className="report-back-button"
          onClick={onBack}
        >
          <span aria-hidden="true">←</span>
          Back to Reports
        </button>

        <h1>Report Preview</h1>

        <p>
          View and download the generated security assessment report.
        </p>
      </header>

      <section
        className="analyst-card report-preview-toolbar"
        aria-label="Report information"
      >
        <div className="report-preview-information">
          <strong>{report.name}</strong>
          <span>{report.format}</span>
        </div>

        <button
          type="button"
          className="report-primary-button"
          disabled={!onDownload}
          onClick={() => onDownload?.(report)}
        >
          <svg
            width="16"
            height="16"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M12 3v12m-5-5 5 5 5-5" />
            <path d="M5 15v5h14v-5" />
          </svg>
          Download Report
        </button>
      </section>

      <section
        ref={viewerRef}
        className={
          report.format === 'HTML'
            ? 'report-document-viewer report-document-viewer-html'
            : 'report-document-viewer'
        }
        aria-label="Document preview"
        tabIndex={0}
      >
        {currentPage ? (
          <article
            className={
              report.format === 'PDF'
                ? 'report-document-paper report-document-paper-pdf'
                : report.format === 'DOCX'
                  ? 'report-document-paper report-document-paper-docx'
                  : 'report-document-paper'
            }
            key={currentPage.id}
            aria-label={
              (report.format === 'DOCX' ? 'Section ' : 'Page ') +
              (currentIndex + 1)
            }
          >
            {currentPage.content}
          </article>
        ) : (
          <p className="report-preview-unavailable" role="status">
            Report preview is not available.
          </p>
        )}
      </section>

      {report.format !== 'HTML' && (
<nav
        className="report-pagination"
        aria-label={
          report.format === 'DOCX'
            ? 'Report sections'
            : 'Report pages'
        }
      >
        <button
          type="button"
          className="report-secondary-button"
          disabled={currentIndex === 0 || totalPages === 0}
          onClick={() => setPageIndex(currentIndex - 1)}
        >
          <span aria-hidden="true">←</span>
          {report.format === 'DOCX'
            ? 'Previous Section'
            : 'Previous Page'}
        </button>

        <span aria-live="polite" aria-atomic="true">
          {report.format === 'DOCX' ? 'Section' : 'Page'}{' '}
          {totalPages ? currentIndex + 1 : 0} of {totalPages}
        </span>

        <button
          type="button"
          className="report-secondary-button"
          disabled={currentIndex >= totalPages - 1}
          onClick={() => setPageIndex(currentIndex + 1)}
        >
          {report.format === 'DOCX'
            ? 'Next Section'
            : 'Next Page'}
          <span aria-hidden="true">→</span>
        </button>
      </nav>
      )}
    </div>
  )
}
