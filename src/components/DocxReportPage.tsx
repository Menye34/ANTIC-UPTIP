import type { DocxRenderedPage } from './docxReportRenderer'

type Props = {
  page: DocxRenderedPage
  pageNumber: number
}

export function DocxReportPage({
  page,
  pageNumber,
}: Props) {
  return (
    <iframe
      key={page.id}
      className="report-docx-page"
      title={`DOCX preview section ${pageNumber}`}
      srcDoc={page.html}
      sandbox=""
      referrerPolicy="no-referrer"
      style={{
        display: 'block',
        width: '100%',
        height: '1123px',
        border: 0,
        backgroundColor: '#ffffff',
      }}
    />
  )
}
