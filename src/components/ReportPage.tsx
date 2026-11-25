import { useState } from 'react'
import type { FormEvent } from 'react'
import './ReportPage.css'

export type ReportType =
  | 'comprehensive'
  | 'executive_summary'
  | 'technical_findings'

export type ReportFormat = 'PDF' | 'HTML' | 'DOCX'

const reportTypes: { value: ReportType; label: string }[] = [
  { value: 'comprehensive', label: 'Comprehensive Security Report' },
  { value: 'executive_summary', label: 'Executive Summary Report' },
  { value: 'technical_findings', label: 'Technical Findings Report' },
]

const reportFormats: ReportFormat[] = ['PDF', 'HTML', 'DOCX']

export type GeneratedReport = {
  id: string
  name: string
  type: ReportType
  format: ReportFormat
  generatedAt: string
}

type ReportPageProps = {
  report?: GeneratedReport
  onPreview?: (report: GeneratedReport) => void
  onDownload?: (report: GeneratedReport) => void
  generationError?: string
  onGenerate?: (type: ReportType, format: ReportFormat) => void
  generating?: boolean
}

export default function ReportPage({
  onGenerate,
  generating = false,
  report,
  onPreview,
  onDownload,
  generationError,
}: ReportPageProps) {
  const [reportType, setReportType] =
    useState<ReportType>(report?.type ?? 'comprehensive')
  const [format, setFormat] = useState<ReportFormat>(report?.format ?? 'PDF')

  function generate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!generating && onGenerate) {
      onGenerate(reportType, format)
    }
  }

  return (
    <div className="report-page">
      <header className="report-heading">
        <nav className="report-breadcrumb" aria-label="Breadcrumb">
          Report
        </nav>
        <h1>Report</h1>
        <p>
          Generate, preview, and download security assessment report.
        </p>
      </header>

      <section className="analyst-card report-generation">
        <h2>Generate Report</h2>

        <form onSubmit={generate}>
          <div className="report-options">
            <div className="report-type-field">
              <label htmlFor="report-type">Report Type</label>
              <select
                id="report-type"
                value={reportType}
                disabled={generating}
                onChange={event =>
                  setReportType(event.target.value as ReportType)
                }
              >
                {reportTypes.map(type => (
                  <option key={type.value} value={type.value}>
                    {type.label}
                  </option>
                ))}
              </select>
            </div>

            <fieldset className="report-format-field">
              <legend>Output Format</legend>
              <div className="report-format-options">
                {reportFormats.map(option => (
                  <label
                    key={option}
                    className={
                      'report-format-option' +
                      (format === option ? ' selected' : '')
                    }
                  >
                    <input
                      type="radio"
                      name="report-format"
                      value={option}
                      checked={format === option}
                      disabled={generating}
                      onChange={() => setFormat(option)}
                    />
                    <span>{option}</span>
                  </label>
                ))}
              </div>
            </fieldset>
          </div>

          <div className="report-form-actions">
            <button
              className="report-primary-button"
              type="submit"
              disabled={!onGenerate || generating}
              title={!onGenerate
                ? 'Report generation is not connected yet'
                : undefined}
            >
              {generating ? 'Generating…' : 'Generate Report'}
            </button>
          </div>
        </form>
      </section>

      {generationError && (
        <p className="report-error" role="alert">
          {generationError}
        </p>
      )}

      {report ? (
        <section
          className="analyst-card report-generated"
          aria-label="Generated Report"
        >
          <h2>Generated Report</h2>

          <dl className="report-generated-fields">
            <div className="report-name-field">
              <dt>Report Name</dt>
              <dd>{report.name}</dd>
            </div>

            <div className="report-metadata">
              <div>
                <dt>Format</dt>
                <dd>{report.format}</dd>
              </div>

              <div>
                <dt>Generated On</dt>
                <dd>
                  <time dateTime={report.generatedAt}>
                    {new Date(report.generatedAt).toLocaleString(
                      'en-GB',
                      {
                        day: '2-digit',
                        month: 'short',
                        year: 'numeric',
                        hour: '2-digit',
                        minute: '2-digit',
                        hour12: false,
                      }
                    )}
                  </time>
                </dd>
              </div>

              <div>
                <dt>Status</dt>
                <dd>Generated</dd>
              </div>
            </div>
          </dl>

          <div className="report-generated-actions">
            <button
              type="button"
              className="report-secondary-button"
              disabled={!onPreview || generating}
              onClick={() => onPreview?.(report)}
            >
              Preview Report
            </button>

            <button
              type="button"
              className="report-primary-button"
              disabled={!onDownload || generating}
              onClick={() => onDownload?.(report)}
            >
              Download Report
            </button>
          </div>
        </section>
      ) : (
      <section className="analyst-card report-empty">
        <svg
          width="40"
          height="40"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
          <path d="M14 2v6h6M8 17v-3M12 17v-6M16 17v-4" />
        </svg>
        <h3>No report generated yet</h3>
        <p>
          Choose a report type and format, then click Generate Report.
        </p>
      </section>
      )}
    </div>
  )
}
